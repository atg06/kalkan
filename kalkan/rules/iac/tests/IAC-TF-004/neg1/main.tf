resource "aws_security_group" "sg" {
  name = "sg"
  ingress {
    description = "access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
