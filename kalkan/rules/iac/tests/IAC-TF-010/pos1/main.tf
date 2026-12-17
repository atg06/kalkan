resource "aws_cloudtrail" "t" {
  name           = "t"
  s3_bucket_name = "logs"
  enable_logging = false
}
