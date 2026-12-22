#!/usr/bin/env bash
# Usage: deploy_stack.sh <stack> <region> <template> <env-type> <Key=Value>...
# Creates a change set, shows what would change and executes it only when EXECUTE=true. The logs are public:
# AWS output goes to a file that is never printed; only actions, logical IDs, types and kinds of error come out.
set -euo pipefail
stack=$1 region=$2 template=$3 env_type=$4
shift 4
export AWS_REGION=$region
log="$RUNNER_TEMP/deploy.log"

report() {
  echo "::error::The deployment of $stack failed. Read the reason in the CloudFormation console."
  grep -ohE '[A-Za-z]*(Error|Exception|Denied)[A-Za-z]*' "$log" | sort -u | head -n 10 || true
  aws cloudformation describe-stack-events --stack-name "$stack" --max-items 40 \
    --query "StackEvents[?contains(ResourceStatus,'FAILED')].[LogicalResourceId,ResourceStatus]" \
    --output text 2>/dev/null || true
  exit 1
}

# A stack that does not exist yet has no status.
status="$(aws cloudformation describe-stacks --stack-name "$stack" --query 'Stacks[0].StackStatus' \
  --output text 2>/dev/null || true)"

aws cloudformation deploy --stack-name "$stack" --template-file "$template" --no-execute-changeset \
  --no-fail-on-empty-changeset --capabilities CAPABILITY_NAMED_IAM --parameter-overrides "$@" \
  --tags team-owner=nube-segura project-name=cfnhooks app-name=cfnhooks \
  repo-name=nubesegura-aws-cfn-hooks "env-type=$env_type" >"$log" 2>&1 || report

change_set="$(grep -oE 'arn:[^ ]+:changeSet/[^ ]+' "$log" | head -n 1 || true)"
if [[ -z $change_set ]]; then
  echo "$stack: no changes"
  exit 0
fi
printf '::add-mask::%s\n' "$change_set"
echo "Changes of $stack (action, logical ID, type, replacement):"
aws cloudformation describe-change-set --change-set-name "$change_set" \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,ResourceType,Replacement]' \
  --output text 2>"$log" || report

if [[ ${EXECUTE:-false} != true ]]; then
  aws cloudformation delete-change-set --change-set-name "$change_set" >"$log" 2>&1 || report
  echo "Nothing was executed. Run again with execute=true."
  exit 0
fi
waiter="stack-update-complete"
if [[ -z $status || $status == REVIEW_IN_PROGRESS ]]; then waiter="stack-create-complete"; fi
aws cloudformation execute-change-set --change-set-name "$change_set" >"$log" 2>&1 || report
aws cloudformation wait "$waiter" --stack-name "$stack" >"$log" 2>&1 || report
echo "$stack: deployed"
