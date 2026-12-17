resource "aws_s3_bucket_public_access_block" "p" {
  bucket = aws_s3_bucket.b.id
  restrict_public_buckets = false # kasıtlı
}
