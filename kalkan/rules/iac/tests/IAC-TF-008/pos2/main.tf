resource "aws_instance" "i" {
  ami = "ami-123"
  root_block_device {
    volume_size = 20
    encrypted   = false
  }
}
