terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "ap-south-1"
}

resource "aws_s3_bucket" "customer_uploads" {
  bucket = "acme-customer-uploads-prod"
}

# Nothing else configured.
# No public access block.
# No encryption.
# No versioning.
# No access logging.
# This is how most S3 buckets get created in tutorials.
