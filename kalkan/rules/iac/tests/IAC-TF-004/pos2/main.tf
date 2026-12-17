resource "aws_security_group" "sg" {
  name = "sg"
  ingress {
    description = "access"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8", "0.0.0.0/0"]
  }
}
