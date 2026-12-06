# PEGASO Normalizer

Normaliza alertas de Wazuh a un esquema canónico común antes de enviarlas a n8n.

## Fuentes soportadas inicialmente

- FortiGate P5 y P14
- Suricata
- Zeek Notice
- PEGASO Behavioral / Isolation Forest

## Principio

Se normalizan los campos comunes y se conservan los campos específicos de cada tecnología dentro de `extensions`.

El evento original de Wazuh no se modifica. Puede incluirse dentro de la salida con `--include-raw` cuando sea necesario para pruebas.

## Prueba en el servidor Wazuh

```bash
python3 /opt/pegaso/wazuh/normalizer/pegaso_normalizer.py \
  --input /var/ossec/logs/alerts/alerts.json \
  --output /tmp/pegaso-normalized.jsonl \
  --stats
```

Para inspeccionar cinco eventos:

```bash
head -5 /tmp/pegaso-normalized.jsonl | python3 -m json.tool
```

## Nota

`network.community_id` queda reservado en v1 y todavía no se calcula. Se añadirá después de validar el mapeo básico y la cobertura de normalización.
