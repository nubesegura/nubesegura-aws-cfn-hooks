# Architecture

Diagrams: [`architect_components.png`](architect_components.png) and [`architect_layers.png`](architect_layers.png) (drafts of the planned design).

## Resource inventory

Planned, nothing is deployed yet. `<region>` is `useast2`, `useast1` or `uswest2`; `<env>` is `dev` or `prod`. `org` marks shared
resources in Shared Services (prod tier). Every resource that accepts tags carries the five mandatory tags.

### Central stack: `stk-useast2-cfnhooks-central-org` (Shared Services, us-east-2)

| Resource | Type | Name | Purpose |
|---|---|---|---|
| Exceptions table | `AWS::DynamoDB::Table` | `tb-useast2-cfnhooks-exceptions-org` | Accepted findings. Keys `account_id`, `exception_key`; PITR, deletion protection, customer managed key, resource policy |
| Data key | `AWS::KMS::Key`, `AWS::KMS::Alias` | `alias/kms-useast2-cfnhooks-data-org` | Encrypts the exceptions table; rotation, 30-day deletion window |
| Findings topic | `AWS::SNS::Topic`, `TopicPolicy`, `Subscription` | `sns-useast2-cfnhooks-findings-org` | Findings and execution errors of the hooks, by email |
| Loader role | `AWS::IAM::Role` | `iamr-useast2-cfnhooks-loader-org` | Lists, adds and removes exceptions; kept for emergencies |
| Audit log | `AWS::Logs::LogGroup` | `/cfnhooks/org/exceptions-audit` | Who changed which exception; 365 days |

### Regional stack: `stk-<region>-cfnhooks-regional-org` (Shared Services, three Regions)

| Resource | Type | Name | Purpose |
|---|---|---|---|
| Package bucket | `AWS::S3::Bucket`, `BucketPolicy` | `bckt-<region>-cfnhooks-packages-<account-id>-org` | Function code by hash, read by the StackSets role of the organization's accounts and, until the rollout and only in us-west-2, by the deploy role of dev |

### Member stack (each development and production account, three Regions)

Installed by two StackSets, one for the development and one for the production accounts. Until the rollout, only in dev and us-west-2:
`stk-uswest2-cfnhooks-member-dev`.

| Resource | Type | Name | Environments | Purpose |
|---|---|---|---|---|
| Check function | `AWS::Lambda::Function` | `fnc-<region>-cfnhooks-check-<env>` | dev, prod | Judges the controls; python3.15, arm64, 512 MB, 25 s |
| Function version | `AWS::Lambda::Version` | number given by Lambda | dev, prod | Published only if the code hash matches; a change of modes or configuration also creates a new one; target of the hooks |
| Check role | `AWS::IAM::Role` | `iamr-<region>-cfnhooks-check-<env>` | dev, prod | Reads the account, reads the exceptions table, publishes findings and errors |
| Invoke role | `AWS::IAM::Role` | `iamr-<region>-cfnhooks-invoke-<env>` | dev, prod | Lets CloudFormation call the function |
| Function log | `AWS::Logs::LogGroup` | `/aws/lambda/fnc-<region>-cfnhooks-check-<env>` | dev, prod | JSON, 90 days |
| Resource hook, warns | `AWS::CloudFormation::LambdaHook` | `NubeSegura::CfnHooks<Env>::ResourceWarn` | dev, prod | Six resource types of the security controls |
| Stack hook, warns | `AWS::CloudFormation::LambdaHook` | `NubeSegura::CfnHooks<Env>::StackWarn` | dev, prod | Tag controls, once per operation |
| Resource hook, blocks | `AWS::CloudFormation::LambdaHook` | `NubeSegura::CfnHooks<Env>::ResourceBlock` | prod, conditional | Only the types whose controls may block |
| Stack hook, blocks | `AWS::CloudFormation::LambdaHook` | `NubeSegura::CfnHooks<Env>::StackBlock` | prod, conditional | Tag controls that may block |

### Used, owned by other repositories

| Resource | Owner |
|---|---|
| Deploy role and permissions boundaries of each account | Account baseline |
| StackSets and pipeline that install the member stack | StackSets deployer |
| Encrypted parameter with the mode of each control in prod | Written by the owner by hand; its value is in no repository |
| Parameter with the web ACL of the organization | Account add-ons |
| Function that receives the catalog and role that reads the exceptions | Controls portal |
| Roles that read and manage the exceptions from the Security account; the key and table policies name them | Findings tracker |
