# INTENTIONAL TEST-ONLY POLICY VIOLATION: static scan input; never apply or deploy.
resource "aws_s3_bucket" "scanner_fixture" {
  bucket = "snyk-iac-test-only-example"
  acl    = "public-read"
}
