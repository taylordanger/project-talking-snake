ACME Certificate Automation
===========================

This repository includes a GitHub Actions workflow template to request ACME certificates
using certbot and the Cloudflare DNS challenge plugin. This is intended for automation
in a controlled environment and uses Let's Encrypt's staging environment by default.

Requirements
- A Cloudflare account managing the DNS for your domain.
- A `CLOUDFLARE_API_TOKEN` GitHub secret with DNS edit permissions for the zone.

How to run
1. Go to the repository Actions tab and select the `Request ACME Certificate (staging)` workflow.
2. Provide `domain` and `email` inputs and run the workflow.
3. Download the produced artifacts (`acme-certs`) which contain `fullchain.pem` and `privkey.pem`.

Important security notes
- The workflow stores Cloudflare API token only as a GitHub secret — do not print it in logs.
- The produced certificates are uploaded as workflow artifacts; handle them securely and rotate keys if compromised.
- For production, switch to Let's Encrypt production endpoint (remove `--staging`) and ensure you respect rate limits.

CI integration
- You can adapt this workflow to deploy certificates to your hosting environment, or to a secret management
  system (e.g., HashiCorp Vault) by adding steps to securely transmit the artifacts.
