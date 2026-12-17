resource "aws_s3_bucket" "b" {
  bucket = "my-bucket"
}
resource "aws_s3_bucket_logging" "l" {
  bucket = aws_s3_bucket.b.id
  target_bucket = "logs"
  target_prefix = "log/"
}
