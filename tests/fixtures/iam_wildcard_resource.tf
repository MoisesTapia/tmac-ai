# Positive fixture: TMAC-AWS-IAM-001 — IAM policy with wildcard resource
# policy is a JSON heredoc string so the rule's "contains" condition can
# find the substring '"Resource": "*"' (double-quoted JSON format).
resource "aws_iam_policy" "wildcard_policy" {
  name = "wildcard-policy"

  policy = <<POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect":   "Allow",
      "Action":   ["s3:GetObject"],
      "Resource": "*"
    }
  ]
}
POLICY
}
