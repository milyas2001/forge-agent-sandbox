# FORGE Infrastructure - Terraform Configuration
# Provisions compute, networking, and storage for FORGE deployment.
#
# Usage:
#   terraform init
#   terraform plan -var="project_name=forge-prod"
#   terraform apply

terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  backend "s3" {
    bucket         = "forge-terraform-state"
    key            = "forge/terraform.tfstate"
    region         = "us-east-1"
    dynamodb_table = "forge-terraform-locks"
    encrypt        = true
  }
}

# ============================================================
# Variables
# ============================================================

variable "project_name" {
  description = "Project name used for resource naming and tagging"
  type        = string
  default     = "forge"
}

variable "aws_region" {
  description = "AWS region for deployment"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
  default     = "dev"
  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "Environment must be dev, staging, or prod."
  }
}

variable "instance_type" {
  description = "EC2 instance type for FORGE nodes"
  type        = string
  default     = "c6i.xlarge"
}

variable "node_count" {
  description = "Number of FORGE worker nodes"
  type        = number
  default     = 3
}

variable "ssh_key_name" {
  description = "SSH key pair name for EC2 instances"
  type        = string
  default     = ""
}

locals {
  common_tags = {
    Project     = var.project_name
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}

# ============================================================
# Provider
# ============================================================

provider "aws" {
  region = var.aws_region
  default_tags {
    tags = local.common_tags
  }
}

# ============================================================
# VPC & Networking
# ============================================================

resource "aws_vpc" "forge" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = {
    Name = "${var.project_name}-vpc"
  }
}

resource "aws_internet_gateway" "forge" {
  vpc_id = aws_vpc.forge.id

  tags = {
    Name = "${var.project_name}-igw"
  }
}

resource "aws_subnet" "public" {
  count                   = 2
  vpc_id                  = aws_vpc.forge.id
  cidr_block              = "10.0.${count.index}.0/24"
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = true

  tags = {
    Name = "${var.project_name}-public-${count.index}"
  }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.forge.id
  cidr_block        = "10.0.${count.index + 10}.0/24"
  availability_zone = data.aws_availability_zones.available.names[count.index]

  tags = {
    Name = "${var.project_name}-private-${count.index}"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.forge.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.forge.id
  }

  tags = {
    Name = "${var.project_name}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

data "aws_availability_zones" "available" {
  state = "available"
}

# ============================================================
# Security Groups
# ============================================================

resource "aws_security_group" "forge_nodes" {
  name_prefix = "${var.project_name}-nodes-"
  vpc_id      = aws_vpc.forge.id
  description = "Security group for FORGE worker nodes"

  # SSH access (restrict in production)
  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # Governor API
  ingress {
    description = "Governor API"
    from_port   = 9092
    to_port     = 9092
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.forge.cidr_block]
  }

  # Executor API
  ingress {
    description = "Executor API"
    from_port   = 9091
    to_port     = 9091
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.forge.cidr_block]
  }

  # Dashboard
  ingress {
    description = "Dashboard"
    from_port   = 3000
    to_port     = 3000
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.forge.cidr_block]
  }

  # Inter-node communication
  ingress {
    description = "Inter-node"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    self        = true
  }

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name = "${var.project_name}-nodes-sg"
  }

  lifecycle {
    create_before_destroy = true
  }
}

# ============================================================
# EC2 Instances (FORGE Nodes)
# ============================================================

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

resource "aws_instance" "forge_node" {
  count                = var.node_count
  ami                  = data.aws_ami.ubuntu.id
  instance_type        = var.instance_type
  key_name             = var.ssh_key_name != "" ? var.ssh_key_name : null
  subnet_id            = aws_subnet.public[count.index % 2].id
  vpc_security_group_ids = [aws_security_group.forge_nodes.id]

  root_block_device {
    volume_size = 100
    volume_type = "gp3"
    iops        = 3000
    throughput  = 125
    encrypted   = true
  }

  user_data = <<-EOF
    #!/bin/bash
    set -euo pipefail

    # Enable cgroups v2 unified hierarchy
    if ! mount | grep -q "cgroup2"; then
      echo "Enabling cgroups v2..."
      sed -i 's/GRUB_CMDLINE_LINUX=""/GRUB_CMDLINE_LINUX="systemd.unified_cgroup_hierarchy=1"/' /etc/default/grub
      update-grub
    fi

    # Install dependencies
    apt-get update
    apt-get install -y \
      curl \
      git \
      build-essential \
      pkg-config \
      libfuse3-dev \
      libseccomp-dev \
      libelf-dev \
      clang \
      llvm \
      docker.io \
      python3 \
      nodejs

    # Install Rust
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    source $HOME/.cargo/env

    # Enable and start Docker
    systemctl enable docker
    systemctl start docker

    # Configure kernel parameters for sandboxing
    sysctl -w kernel.unprivileged_userns_clone=1
    sysctl -w user.max_user_namespaces=65536
    echo "kernel.unprivileged_userns_clone=1" >> /etc/sysctl.d/99-forge.conf
    echo "user.max_user_namespaces=65536" >> /etc/sysctl.d/99-forge.conf

    echo "FORGE node ${count.index} provisioned" > /opt/forge-ready
  EOF

  tags = {
    Name = "${var.project_name}-node-${count.index}"
    Role = "forge-worker"
  }
}

# ============================================================
# EBS Volume for persistent storage
# ============================================================

resource "aws_ebs_volume" "forge_data" {
  count             = var.node_count
  availability_zone = aws_instance.forge_node[count.index].availability_zone
  size              = 200
  type              = "gp3"
  iops              = 3000
  throughput        = 125
  encrypted         = true

  tags = {
    Name = "${var.project_name}-data-${count.index}"
  }
}

resource "aws_volume_attachment" "forge_data" {
  count       = var.node_count
  device_name = "/dev/xvdf"
  volume_id   = aws_ebs_volume.forge_data[count.index].id
  instance_id = aws_instance.forge_node[count.index].id
}

# ============================================================
# CloudWatch Monitoring
# ============================================================

resource "aws_cloudwatch_log_group" "forge" {
  name              = "/forge/${var.environment}"
  retention_in_days = 30

  tags = {
    Name = "${var.project_name}-logs"
  }
}

# ============================================================
# Outputs
# ============================================================

output "vpc_id" {
  description = "VPC ID"
  value       = aws_vpc.forge.id
}

output "node_public_ips" {
  description = "Public IPs of FORGE nodes"
  value       = aws_instance.forge_node[*].public_ip
}

output "node_private_ips" {
  description = "Private IPs of FORGE nodes"
  value       = aws_instance.forge_node[*].private_ip
}

output "log_group" {
  description = "CloudWatch log group name"
  value       = aws_cloudwatch_log_group.forge.name
}
