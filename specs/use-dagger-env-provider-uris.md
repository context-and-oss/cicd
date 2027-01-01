# Use full environment provider URIs for Dagger secrets

Dagger 1.0 rejects the old environment shorthand because secret arguments
now require a [full provider URI](https://docs.dagger.io/config/secrets/).
A caller can fail before the pipeline starts, even when the step declares
the expected variable.

Pass the variable name as `env://NAME` in the workflows, Azure DevOps
templates and local hook. Keep the existing environment mappings and the
conditions that omit optional flags. Use the same form in the setup guides
and in the proxy's startup instructions.

Update `scripts/ado_templates.py` and `scripts/tests/test_ado_templates.py`
together. The validator must accept the full URI in an argument array and
reject the shorthand even when the variable is declared. A missing variable
declaration must still fail validation.
