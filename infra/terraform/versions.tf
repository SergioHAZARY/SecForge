terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }
  # État distant recommandé (chiffré, verrouillé) : décommentez et adaptez.
  # backend "s3" {
  #   bucket         = "my-tfstate-bucket"
  #   key            = "secforge/terraform.tfstate"
  #   region         = "eu-west-3"
  #   encrypt        = true
  #   dynamodb_table = "terraform-locks"
  # }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project   = "secforge"
      ManagedBy = "terraform"
    }
  }
}
