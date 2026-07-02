provider "aws" {
  region     = "us-west-2"
  access_key = "AKIAIOSFODNN7EXAMPLE"          # TF004: hardcoded credential
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" # TF004
}

variable "db_password" {
  default = "SuperSecret123!"  # TF005: secret as default
}

resource "aws_s3_bucket" "public" {
  bucket = "my-public-bucket"
  acl    = "public-read"        # TF001
  # TF007: no tags
}

resource "aws_security_group" "web" {
  name = "web-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"] # TF002: SSH open to the world
  }
  tags = { Name = "web" }
}

resource "aws_db_instance" "main" {
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  storage_encrypted   = false   # TF003
  publicly_accessible = true    # TF006
  tags                = { Name = "main-db" }
}
