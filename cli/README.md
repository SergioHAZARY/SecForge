# secforge (CLI)

```sh
pip install ./cli            # ou : uv tool install ./cli
secforge login --url https://secforge.example.org --email ci@example.org
secforge scan https://github.com/OWASP/NodeGoat.git --fail-on HIGH --format sarif -o secforge.sarif
secforge report <scan-id> --format pdf -o rapport.pdf
secforge soc ingest /var/log/auth.log --format auth --host bastion-01
```

Variables d'environnement (CI) : `SECFORGE_URL`, `SECFORGE_EMAIL`, `SECFORGE_PASSWORD`.

Codes de sortie : `0` succès · `1` seuil de sévérité dépassé ou gate bloquante · `2` erreur / analyse en échec · `3` authentification.
