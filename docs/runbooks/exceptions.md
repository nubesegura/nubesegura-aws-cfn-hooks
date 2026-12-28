# Exceptions of the hooks

An exception accepts one finding for a limited time. It is stored in the table
`tb-useast2-cfnhooks-exceptions-org` of Shared Services (us-east-2). It is written with
`scripts/exceptions.py` and, when registration is enabled in the portal, by the controls portal,
which is meant to register new exceptions. Exceptions are confidential: do not paste the output of
the command, or an export of the table, into an issue, a pull request or any file of this repository.

## Portal registrations

When registration is enabled in the portal, it is designed to write only a key that has no record, or
whose record has expired, and not to change an active exception. Its records are listed, replaced and
removed with the command like any other: to undo a registration, use `remove`. The portal keeps its
own audit records, in the objects `audit/<yyyy>/<mm>/<dd>/` of its data bucket; the audit log of the
command does not hold them.

When a record changed unexpectedly, run `list` and read its `created_by` and `created_at`, then
compare them with the audit log of the command and with the audit records of the portal.

## Before

Linux with [uv](https://docs.astral.sh/uv/), from the root of the repository:

```bash
uv venv --allow-existing --python 3.15 .venv
uv pip sync --python .venv/bin/python --require-hashes requirements-dev.lock
export PYTHONPATH=src/hooks/cfnhooks/src
aws sso login --profile <profile>
```

`<profile>` is the SSO profile of Shared Services whose permission set may assume the loader role.
The permission set must also allow `sts:AssumeRole` on the loader role. The command assumes that role
for one hour and records your SSO user name, without its domain, as the author.

If that permission set is removed and assigned again, its role gets another suffix and the command is
refused (`AssumeRole: AccessDenied`). Update the secret `LOADER_PRINCIPAL_ARN` of the GitHub
environment `infra` with the new role, and run the workflow `infra-deploy` with target `central` and
`execute` on.

## List

```bash
.venv/bin/python scripts/exceptions.py --profile <profile> list
.venv/bin/python scripts/exceptions.py --profile <profile> list --account <account-id>
```

Each record is shown with its key, which is what the hooks look up, and its expiry.

- `EXPIRED` no longer applies. It is deleted by itself about 30 days later.
- A record that expires more than 180 days ahead is not in force: remove it, or replace it with `add`.
- `CHECK THIS RECORD` was not written as the command writes it: the lines `PROBLEM` say why. An
  attribute that disagrees with the key is not what the exception covers. An expiry that is not a date
  makes the hooks treat the record as a table error. Find out who wrote it, and remove it with the
  parts shown from the key.

The command builds the key from the parts you give, so it cannot remove every record. It cannot
reach a key of another shape, of a control that does not exist or of another Region, and for a stack
name that still ends in a StackSet ID, `remove` targets the key without that ID, which may be a good
record. The hooks do not look up any of these, and some are listed as a plain `Exception:`. Before
you type `remove`, check that the key in the confirmation is the key of the record you mean. If the
command cannot reach a record, leave it and tell the owner.

## Add

```bash
.venv/bin/python scripts/exceptions.py --profile <profile> add \
  --control SC-AWS-LAMBDA-002 --account <account-id> --region us-west-2 \
  --stack example-stack --logical-id ExampleFunction \
  --expires <YYYY-MM-DD> --reason "Why the finding is accepted"
```

- Every part is exact. There are no wildcards.
- `--expires` is the last day on which the exception applies, to the end of that day in UTC: from
  today to 180 days ahead.
- The tag controls (`SC-AWS-TAG-001`, `SC-AWS-TAG-002`) cover the complete stack: give no
  `--logical-id`. Every other control needs one. They are judged at the root stack, so give the name
  of the root stack.
- The stack need not exist yet.
- StackSet instance (`StackSet-<name>-<uuid>`): the final ID is removed for you.
- Nested stack: give its full name without the random ending. It is usually `<parent>-<LogicalId>`,
  but CloudFormation may shorten a very long name, so copy it from the real stack name. The command
  cannot tell whether a name is nested, so it keeps what you give and warns when the ending looks
  random.

The command shows the record and asks you to type `add`. If an exception with the same key exists,
even an expired one, it shows both and asks for `replace`. Any other answer writes nothing.

## Remove

```bash
.venv/bin/python scripts/exceptions.py --profile <profile> remove \
  --control SC-AWS-LAMBDA-002 --account <account-id> --region us-west-2 \
  --stack example-stack --logical-id ExampleFunction
```

It shows the record and asks you to type `remove`.

## After a change

The hooks read the table with an eventually consistent read: a new or removed exception can take a
moment to be seen. If an operation that started right after the change still reports the old state,
run it again.

## Audit

Before each write the command records the action, the author and the record before and after in the
log group `/cfnhooks/org/exceptions-audit`, for the retention period set in `templates/central.yaml`.
If that record cannot be written, nothing is written to the table. The loader role cannot read the
log; use an administrator of Shared Services.

A record states what was about to be done. Read it together with the records of `"action": "failed"`:

- Each change has an `id`. A `failed` record names in `of` the change whose write returned an error,
  and in `code` the error.
- A change with no `failed` record was accepted by the table, unless the command was interrupted or
  the failure could not be recorded (the command says so, with the `id`).
- A change with a `failed` record must not be taken as made. It is not always certain that it was not:
  after a timeout, or `ConditionalCheckFailedException` after a retry, the write may be applied.
  Confirm with `list`.

By hand, write the table only with the command. To review who assumed the loader role, use
CloudTrail.

## Messages

| Message | What to do |
|---|---|
| `Rejected: ...` | It says why. The table was not changed, unless it says `may or may not be applied` or `already applied` |
| `AWS error, nothing was written` | Sign in again; check that the profile is the right one |
| `the record changed after it was shown` | Run `list`, then repeat if still needed |
| `may or may not be applied` | Run `list` before doing anything else |
| `could not be recorded either` | Note outside the log that the change with that `id` failed |

## Recovery of the table

The table has point-in-time recovery (35 days) and deletion protection. Do not add it to an AWS
Backup plan (owner decision, 2026-12-28). The sequences below were checked against the AWS
documentation but **have not been rehearsed**. Creating, changing and deleting these resources needs
the approval of the owner.

**While the table does not answer or holds wrong data**, the hooks judge each control without the
exceptions they cannot read, and send an error email when the table does not answer. In WARN nothing
is stopped. If a control in FAIL stops resources that have an exception, disable the hook first, in
the affected account and Region (CloudFormation console, Hooks, Disable), and enable it again at the
end.

**A few records lost or wrong:** with the command, remove the wrong ones and add the missing ones,
taking the values from the audit log and, for portal registrations, from the audit records of the
portal, with the rules of [No backup to restore](#no-backup-to-restore). This needs no restore.

In the commands below, run as an administrator of Shared Services:

```bash
export AWS_PROFILE=<admin-profile> AWS_REGION=us-east-2
TABLE=tb-useast2-cfnhooks-exceptions-org
STACK=stk-useast2-cfnhooks-central-org
```

### The table exists and its data is damaged

1. A restore is a copy, and the table policy denies copies (statement `NoCopies`). Remove that
   statement from `ExceptionsTable` in `templates/central.yaml`, merge, and run the workflow
   `infra-deploy` with target `central` and `execute` on.
2. Restore to a second table:

   ```bash
   aws dynamodb restore-table-to-point-in-time --source-table-name "$TABLE" \
     --target-table-name "$TABLE-restore" --restore-date-time <time-before-the-damage>
   aws dynamodb wait table-exists --table-name "$TABLE-restore"
   aws dynamodb scan --table-name "$TABLE-restore"
   ```

3. The copy has no resource policy, deletion protection, point-in-time recovery, TTL or tags, and the
   hooks do not read it. It holds confidential data. In the real table, with the command: **remove**
   the records that are wrong or that did not exist before, and add the missing ones. The copy is
   older than the damage: before changing anything, check each difference against the audit of the
   command and of the portal for changes after `<time-before-the-damage>`. Do not add what was removed
   or shortened since, and keep what was added since.
4. Delete the copy: `aws dynamodb delete-table --table-name "$TABLE-restore"`.
5. Put the `NoCopies` statement back, run `infra-deploy` again and verify the policy (last step of the
   next section).

### The table was deleted

Do not change `NoCopies`: the policy went with the table. Do not run `infra-deploy` before step 5. A
normal deployment does not recreate a table that was deleted outside the stack.

1. Deleting a table with point-in-time recovery leaves a system backup for 35 days. Find it and
   restore it under the original name. If the list is empty, run it without `--table-name`.

   ```bash
   aws dynamodb list-backups --table-name "$TABLE" --backup-type SYSTEM
   aws dynamodb restore-table-from-backup --target-table-name "$TABLE" --backup-arn <backup-arn> \
     --sse-specification-override \
     Enabled=true,SSEType=KMS,KMSMasterKeyId=alias/kms-useast2-cfnhooks-data-org
   aws dynamodb wait table-exists --table-name "$TABLE"
   ```

2. A restore does not bring back deletion protection, point-in-time recovery, TTL or tags. Set them,
   and check that the key is the customer managed one:

   ```bash
   aws dynamodb update-table --table-name "$TABLE" --deletion-protection-enabled
   aws dynamodb wait table-exists --table-name "$TABLE"
   aws dynamodb update-continuous-backups --table-name "$TABLE" \
     --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true,RecoveryPeriodInDays=35
   aws dynamodb update-time-to-live --table-name "$TABLE" \
     --time-to-live-specification Enabled=true,AttributeName=expires_ttl
   aws dynamodb describe-table --table-name "$TABLE" --query 'Table.[TableArn,SSEDescription]'
   aws dynamodb tag-resource --resource-arn <table-arn> --tags \
     Key=team-owner,Value=nube-segura Key=project-name,Value=cfnhooks Key=app-name,Value=cfnhooks \
     Key=repo-name,Value=nubesegura-aws-cfn-hooks Key=env-type,Value=org
   ```

3. Take the table out of the stack, because a resource that the stack already holds cannot be
   imported. Copy the deployed `templates/central.yaml` outside the repository, remove the whole
   `ExceptionsTable` resource and change nothing else. The table is kept (`DeletionPolicy`).

   ```bash
   PARAMETERS=(ParameterKey=AlertEmail,UsePreviousValue=true
     ParameterKey=OrganizationId,UsePreviousValue=true
     ParameterKey=OrganizationPaths,UsePreviousValue=true
     ParameterKey=LoaderPrincipalArn,UsePreviousValue=true)
   aws cloudformation create-change-set --stack-name "$STACK" --change-set-name table-out \
     --change-set-type UPDATE --capabilities CAPABILITY_NAMED_IAM \
     --template-body file://<copy-without-table> --parameters "${PARAMETERS[@]}"
   aws cloudformation wait change-set-create-complete --stack-name "$STACK" --change-set-name table-out
   aws cloudformation describe-change-set --stack-name "$STACK" --change-set-name table-out
   ```

   Execute only if the single change is the removal of `ExceptionsTable`, with the table retained:

   ```bash
   aws cloudformation execute-change-set --stack-name "$STACK" --change-set-name table-out
   aws cloudformation wait stack-update-complete --stack-name "$STACK"
   ```

4. Import the table. The workflow cannot do this. Make a second copy of the template: complete,
   including `ExceptionsTable` with its `DeletionPolicy`, but **without** its `ResourcePolicy`
   property.

   ```bash
   aws cloudformation create-change-set --stack-name "$STACK" --change-set-name table-in \
     --change-set-type IMPORT --capabilities CAPABILITY_NAMED_IAM \
     --template-body file://<copy-without-policy> --parameters "${PARAMETERS[@]}" \
     --resources-to-import '[{"ResourceType":"AWS::DynamoDB::Table",
       "LogicalResourceId":"ExceptionsTable",
       "ResourceIdentifier":{"TableName":"tb-useast2-cfnhooks-exceptions-org"}}]'
   aws cloudformation wait change-set-create-complete --stack-name "$STACK" --change-set-name table-in
   aws cloudformation describe-change-set --stack-name "$STACK" --change-set-name table-in
   ```

   Execute only if the single change is the import of `ExceptionsTable`:

   ```bash
   aws cloudformation execute-change-set --stack-name "$STACK" --change-set-name table-in
   aws cloudformation wait stack-import-complete --stack-name "$STACK"
   ```

5. Run `infra-deploy` with target `central` and `execute` on, with the complete template.
   CloudFormation writes a table policy only when the policy in the template changes, which is why
   step 4 left it out. Until this step ends, the table has no policy. Verify it, then check the data
   with `list`:

   ```bash
   aws dynamodb get-resource-policy --resource-arn <table-arn> --query Policy --output text
   ```

### No backup to restore

The table starts empty: do step 3 and then step 5 of the previous section, with no import. Then load
the exceptions again from the audit log, which holds the changes of its retention period. Take the
changes in order, do not add what was later removed or has expired, and confirm the result with
`list`.

A change with a `failed` record may have been applied. When in doubt, choose no exception: apply a
`remove` even if it has a `failed` record; apply an `add` or `replace` with one only after confirming
it was intended; if a failed `replace` shortened the expiry, use the shorter one.

Portal registrations are not in that log. Take them from the audit records of the portal. To read
`audit/` of its bucket you need to be one of its administrative readers, or `SecOps` once that access
is granted. Take only records of the hooks whose result is `registered`; one with no result or
`not confirmed` follows the `failed` rule above. Do not load one that the log of the command shows
removed or replaced later, or that has expired. The records give the creator, the key and the expiry
but not the reason: ask the creator for it.

Check the retention in force (lifecycle rule of `audit/` in its bucket) before relying on these
records.

## Left behind by a failed first installation

The audit log group and the table have deletion protection, and the log group is created before the
loader role and the table. If the first installation fails later (for example while TTL or
point-in-time recovery of the table are being set), the rollback cannot delete the log group, or the
table if it exists, and the next attempt fails because the name is taken. To see what is there, as an
administrator of Shared Services:

```bash
aws logs describe-log-groups --profile <admin-profile> --region us-east-2 \
  --log-group-name-prefix /cfnhooks/org/exceptions-audit
aws dynamodb describe-table --profile <admin-profile> --region us-east-2 \
  --table-name tb-useast2-cfnhooks-exceptions-org \
  --query 'Table.[TableStatus,DeletionProtectionEnabled,ItemCount]'
```

A log group or a table that is there while the stack does not list it as its resource is such a
leftover. Removing either protection, and then the resource, needs the approval of the owner.
