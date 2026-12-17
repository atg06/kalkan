resource "aws_security_group" "sg" {
  name = "sg"
  ingress {
    description = "access"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
