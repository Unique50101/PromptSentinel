# PromptSentinel

Scan issue, pull request, and comment text before passing it to an AI agent. The action removes HTML comments, invisible Unicode controls, active embedded HTML, and encoded strings only when decoded text matches known prompt instruction patterns. It writes sanitized text and JSON findings to step outputs. Choose warn, label, or fail behavior.

A second check scans workflow YAML for event text inserted into prompt-like commands in jobs that also use secrets and write permissions.

## Example

    name: Triage issue
    on:
      issues:
        types: [opened, edited]
    permissions:
      contents: read
      issues: read
    jobs:
      triage:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - id: sentinel
            uses: uniqueopensource/PromptSentinel@main
            with:
              policy: fail
          - name: Pass sanitized issue text to the agent
            if: steps.sentinel.outputs.has-findings == 'false'
            env:
              ISSUE_TEXT: ${{ steps.sentinel.outputs.cleaned-text }}
            run: your-agent --input-env ISSUE_TEXT

The action reads issue and pull request titles and bodies plus comment bodies when present. For other events, pass text using the text input.

## Policies

- warn reports findings and continues. This is the default.
- fail returns a failing status if any finding is detected.
- label applies a label to the issue or pull request. Set label to an existing label and grant Issues: write to the workflow token.

Outputs are available as steps.<id>.outputs.cleaned-text, findings, and has-findings. The original event payload is not modified.

## Limits

Detection is heuristic and cannot establish that arbitrary text is safe. The workflow audit is heuristic, too. Review findings manually. It does not fully parse YAML aliases, reusable workflows, shell indirection, or custom agent wrappers. Feed sanitized output to agents as untrusted input.

## Tests

Run node --test.

## License

MIT
