# Intent: resolve the release-drift installer from the workflow commit

Use GitHub's same-repository reference because the installer belongs to the
same revision as the release-drift workflow. Keep the existing checkout for
release history and tags. The repository surface check accepts only literal
references to declared action manifests and still rejects untrusted owners.
