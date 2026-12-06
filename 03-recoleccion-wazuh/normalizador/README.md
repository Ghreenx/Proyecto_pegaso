# Wazuh - PEGASO

Este directorio almacena únicamente configuraciones y reglas necesarias para PEGASO.

## Archivos previstos

- `local_rules.xml`: reglas locales PEGASO/Zeek/NDR validadas.
- `normalizer/`: normalizador PEGASO previo a n8n.
- `integration/`: integración Wazuh -> PEGASO/n8n.

## Seguridad

No subir contraseñas, API keys, tokens, claves privadas ni credenciales del Indexer/Dashboard.

## Despliegue

En el servidor Wazuh:

```bash
cd /opt/pegaso
git pull
./deploy/deploy-wazuh.sh
```

El script realiza backup, validación con `wazuh-analysisd -t` y reinicio del manager únicamente si la configuración es válida.
