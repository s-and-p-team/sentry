# Sentry on DAM: the demo

The demo of Sentry running on [DAM](https://github.com/dam-agents/dam): DAM's tool access decided by OPA, its rules filled in by Sentry from each agent's description and from the company security policy, and each call's data checked against the policy's data rules.

Sentry has two components: aiac (automated access control management) and dg (data governance). On DAM it runs as an extension inside DAM, on the DAM fork's `dam_integration` branch ([s-and-p-team/dam](https://github.com/s-and-p-team/dam/tree/dam_integration), `packages/sentry`), and depends only on this repo.

| Path | What it is |
|---|---|
| [`film/`](film/README.md) | The narrated film, `film/sentry_tool_access_on_opa.mp4`, and everything that records and renders it: the recorder, the takes, the narration and the timeline |
| [`setup/`](setup/) | Sets up a DAM install for the story: the people, their agents, the GitHub connection and Sentry (`setup.mjs`); `cleanup.sh` resets it |
| [`sentry-overview-slide.html`](sentry-overview-slide.html) | The overview slide |

## Run the story without recording

The story's three acts and the written-policy check are DAM's e2e Sentry tier, on the DAM fork: [`packages/e2e/integration/src/tests/sentry/`](https://github.com/s-and-p-team/dam/blob/dam_integration/packages/e2e/integration/src/tests/sentry/README.md). That is the way to check the demo still works.

## Record and render the film

See [`film/README.md`](film/README.md). The videos and the narration are stored with Git LFS (`git lfs pull` after cloning).
