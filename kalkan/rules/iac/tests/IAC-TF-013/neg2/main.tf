resource "aws_kms_key" "k" {
  customer_master_key_spec = "RSA_2048"
}
