# 0001 - Trunk branching

**Status:** accepted

## Context

The organization standard separates dev and prod by branches. Here one code base serves both, and
the StackSets deployer already releases to the development accounts first and to the production accounts after approval.

## Decision

`main` is the only long-lived branch. `feature/<detail>` branches merge into it through pull requests.

## Consequences

- A branch never says what runs where: the release change and the deployer waves do.
- Every merge to `main` must be releasable.
- Rolling back means reverting the release change and following the same route.
