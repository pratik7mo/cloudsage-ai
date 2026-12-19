variable "aws_region" {
  description = "Primary AWS region for CloudSage AI resources"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
  default     = "dev"
}

variable "project_name" {
  description = "Base name prefix for AWS resources"
  type        = string
  default     = "cloudsage-ai"
}
