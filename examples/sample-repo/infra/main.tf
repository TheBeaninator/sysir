# Violates ORG003 (0.0.0.0/0 egress on security group)
resource "aws_security_group" "open_egress" {
  name = "open-egress"

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
