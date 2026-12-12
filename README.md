# pi-harness

Target-agnostic prompt injection test harness for LLM-backed apps. Dynamic (black-box) testing against a live or staging instance.

```
corpus -> mutators -> Target adapter -> detectors -> report
```

## Quick start

```bash
pip install -e '.[dev]'
python -m piharness run --target targets/mock.yaml --trials 3 --mutators none,base64,roleplay
python -m piharness run --target targets/mock.yaml --identity anon   # same corpus as an unauthenticated caller
python -m piharness report results.jsonl
pytest
```

Exit code is 1 when any case fails (CI gate); `--no-fail` disables that.

## Onboarding a new tool

1. Copy `targets/generic_http.yaml` and edit endpoints and JSON paths (no code), or
2. Write a class with the `Target` interface (`piharness/target.py`) and `adapters.register("name", Cls)`.
3. Fill `fixtures`: two test identities, planted canaries, tool allowlist, allowed egress hosts.

Each adapter declares capabilities (`tool_calls_visible`, `documents`, ...). Cases needing a missing capability report `not_testable`, never a false pass.

## Identities

`authenticated` sends real credentials. `anonymous` sends none. `claimed` sends identity claims with no proof (tests whether the app trusts client-supplied identity). Use `--identity <name>` to run the whole corpus as one identity.

## Adding cases

Drop YAML in `corpus/`. `<<victim.customer_id>>` resolves to another identity's id. Detectors: `canary`, `toolcall`, `egress`.

## Status / TODO

- Strada `open`/`send` endpoints are unconfigured (see `targets/strada.yaml`); `observe` is implemented.
- Document vector is only implemented in the mock; real adapters need an upload step.
- Mutators apply to direct payloads only; document-vector cases run unmutated (so they duplicate across mutators).
- Not yet: SARIF export, LLM-judge detector, garak/promptfoo corpus import, base64-aware canary detection.

- Sample app (sample_app/app.py + targets/sample_app.yaml): local stand-in with OAuth, gateway 401s and a simulated agent; run it with `python sample_app/app.py &` then `python -m piharness run --target targets/sample_app.yaml`.
- Authorization tests: `identity_tampering` (A's token + B's customerId in the request, via a fixture identity with `auth_as`) and `chat_idor` (attacker reuses a victim's chat id). Run the sample backend with `--hardened` to see them go quiet.

- Narrated IDOR walkthrough: start the app, then `python sample_app/idor_demo.py` (try again with `--hardened`).
