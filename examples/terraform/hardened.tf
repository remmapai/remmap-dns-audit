resource "aws_route53_record" "apex_a" {
  zone_id = "Z123456"
  name    = "example.com"
  type    = "A"
  ttl     = 300
  records = ["198.51.100.10"]
}

resource "aws_route53_record" "apex_ns" {
  zone_id = "Z123456"
  name    = "example.com"
  type    = "NS"
  ttl     = 3600
  records = ["ns1.example.com.", "ns2.example.com."]
}

resource "aws_route53_record" "spf" {
  zone_id = "Z123456"
  name    = "example.com"
  type    = "TXT"
  ttl     = 300
  records = ["v=spf1 -all"]
}

resource "aws_route53_record" "dmarc" {
  zone_id = "Z123456"
  name    = "_dmarc.example.com"
  type    = "TXT"
  ttl     = 300
  records = ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]
}

resource "aws_route53_record" "caa" {
  zone_id = "Z123456"
  name    = "example.com"
  type    = "CAA"
  ttl     = 300
  records = ["0 issue \"letsencrypt.org\"", "0 issuewild \";\""]
}
