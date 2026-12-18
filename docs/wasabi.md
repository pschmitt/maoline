# Wasabi

maoline reads Wasabi's S3 and IAM APIs with an access key and signs the
requests itself (AWS Signature Version 4); no AWS CLI or SDK is needed.

Wasabi keeps no audit log that a tenant can read. maoline therefore
compares what it sees from one poll to the next: it notices that a
bucket lost its versioning or half its data, or that an access key
appeared, but not who did it. Announce your own changes with
`maoline maintenance add` (see [maintenance windows](maintenance-windows.md)).

## Credentials

Create a user for maoline with read-only rights and an access key. Put the
key into an AWS shared credentials file:

```ini
# ~/.aws/credentials
[wasabi]
aws_access_key_id = AKIA…
aws_secret_access_key = …
```

```toml
[[wasabi]]
name = "wasabi"
region = "eu-central-2"   # the account's home region
```

Or give the key directly, with the secret in a file of its own:

```toml
[[wasabi]]
name = "wasabi"
access_key_id = "AKIAEXAMPLE"
secret_access_key_file = "/run/secrets/maoline-wasabi"
```

A policy that is enough for everything maoline reads:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:ListBucket",
        "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketPolicy", "s3:GetBucketAcl", "s3:GetBucketTagging",
        "iam:ListUsers", "iam:ListAccessKeys", "iam:ListGroupsForUser",
        "iam:ListAttachedUserPolicies"
      ],
      "Resource": "*"
    }
  ]
}
```

Whatever the key may not read is skipped and keeps its last known value;
without the IAM rights only the buckets are watched.

## What is read

| API | Call | Becomes |
| --- | --- | --- |
| S3 | `ListBuckets`, `GetBucketLocation` | `bucket.new`, `bucket.gone` |
| S3 | `GetBucketVersioning` | `bucket.versioning_changed` |
| S3 | `GetObjectLockConfiguration` | `bucket.object_lock_changed` |
| S3 | `GetBucketPolicy`, `GetBucketAcl` | `bucket.policy_changed`, `bucket.acl_changed`, `bucket.public` |
| S3 | `ListObjectsV2` | `bucket.shrunk` |
| IAM | `ListUsers`, `ListAccessKeys`, `ListGroupsForUser`, `ListAttachedUserPolicies` | `iam.user_new`, `iam.user_gone`, `iam.user_changed`, `iam.key_new`, `iam.key_gone`, `iam.key_status_changed` |

## Severities

| Event | Severity |
| --- | --- |
| A bucket disappears, becomes public, loses versioning or object lock | critical |
| A bucket shrinks by more than `shrink_critical_percent` (50) | critical |
| A bucket shrinks by more than `shrink_percent` (20) | warning |
| A new IAM user or access key, a reactivated key, changed groups or policies | warning |
| A changed bucket policy or ACL | warning |
| A new bucket, a deleted or deactivated key | info |

A bucket counts as public when its ACL grants anything to `AllUsers` or
`AuthenticatedUsers`, or its policy allows anything to the principal `*`.

## Bucket sizes

To notice mass deletion, maoline lists every bucket's objects and adds up
their sizes, at most every `usage_interval_minutes` (60). Wasabi does not
charge for these requests, but a large bucket takes a while to list:
buckets with more than `max_objects` (1,000,000) objects are not counted.
Turn counting off with `usage = false`.

When a listing fails half way (Wasabi drops a connection now and then),
the last known size stands and the next poll counts again; the rest of the
poll goes on. Every request that fails on the way, without an answer, is
tried twice more after a short pause before it counts as failed.

Pruning a backup repository shrinks its bucket on purpose. Raise
`shrink_percent`, or announce the prune with `maoline maintenance add`.

## Buckets

`buckets` limits the watch to some buckets (glob patterns, e.g.
`["restic-*"]`); IAM is watched either way unless `iam = false`.

## Skipping resources

Discovery is the default: without `buckets`, every bucket the credentials can
see is watched, and new ones are picked up on the next poll. Skip
ephemeral ones (build VMs, test buckets) by name or tag:

```toml
exclude_names = ["tmp-*"]
exclude_tags = ["ephemeral"]
```

A tag pattern is `key` (the tag is there) or `key=value`; both are globs.
Bucket tags are read only when `exclude_tags` is set (one request per
bucket). A skipped bucket is not reported at all, not even when it goes
away.
