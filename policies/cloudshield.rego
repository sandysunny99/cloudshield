package cloudshield

deny[msg] {
    some i
    input.s3_buckets[i].public == true
    msg = "S3 bucket is public"
}

deny[msg] {
    some i
    input.s3_buckets[i].encryption == false
    msg = "S3 encryption disabled"
}

deny[msg] {
    some i
    contains(input.iam_roles[i].policy, "*:*")
    msg = "IAM full wildcard access"
}

deny[msg] {
    some sg
    some rule
    input.security_groups[sg].inbound[rule].cidr == "0.0.0.0/0"
    msg = "Security group open to world"
}

deny[msg] {
    some sg
    some rule
    input.security_groups[sg].inbound[rule].port == 80
    input.security_groups[sg].inbound[rule].cidr == "0.0.0.0/0"
    msg = "Public HTTP open to internet"
}

# Structured policy statements from the read-only AWS collector
deny[msg] {
    some i, j
    pol := input.iam_roles[i].policies[j]
    pol.action == "*"
    pol.resource == "*"
    msg = "IAM full wildcard access"
}

deny[msg] {
    some i
    input.s3_buckets[i].encryption.enabled == false
    msg = "S3 encryption disabled"
}
