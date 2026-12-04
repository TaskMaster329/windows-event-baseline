# TLS certificates (self-signed)

Generated automatically by `scripts/ensure-tls-cert.sh` on install/start/update.

Files:
- `tls.crt` — certificate
- `tls.key` — private key (mode 0640)

To regenerate:

```bash
sudo rm -f /opt/weba/deploy/certs/tls.crt /opt/weba/deploy/certs/tls.key
sudo WEBA_PUBLIC_HOST=weba.example.local /opt/weba/scripts/ensure-tls-cert.sh
sudo systemctl restart weba
```

Do not commit real key material.
