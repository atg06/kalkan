resource "aws_lb" "l" {
  name = "l"
  access_logs {
    bucket  = "logs"
    enabled = false
  }
}
