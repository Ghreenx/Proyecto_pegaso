# Guía: caja fuerte automática (copiador de originales)

Objetivo: copiar a `evidence_original` el documento original del Wazuh Indexer de cada alerta vinculada a un episodio (9 009 hoy) y, a partir de ahí, las de los vínculos nuevos, cada 5 minutos. También se copian solos los registros incrustados de los Discovery TI positivos nuevos.

| Pieza | Dónde | Qué es |
|---|---|---|
| Migración 008 | PostgreSQL (n8n) | Usuario `pegaso_evidence` (solo leer y añadir originales), registro de intentos fallidos y vista de pendientes |
| Workflow "PEGASO - Evidence Vault" | n8n (nuevo) | Webhooks `pending` y `store` con clave `X-PEGASO-Token`; copia programada de los incrustados |
| Copiador | Wazuh | `pegaso_evidence_retriever.py` + temporizador cada 5 min; usuario del Indexer de solo lectura |

## Paso 1 — n8n, como root: migración 008

```text
mkdir -p /tmp/pegaso-kit-vault && tar xzf /tmp/pegaso-kit-vault-n8n.tgz -C /tmp/pegaso-kit-vault
bash /tmp/pegaso-kit-vault/aplicar_008.sh
```

Hace un respaldo completo, un ensayo que se deshace, pide `APLICAR` y aplica. Al final **muestra una vez la contraseña de `pegaso_evidence`**: cópiala para el paso 3.

## Paso 2 — Wazuh, como root: instalar el copiador (apagado)

```text
mkdir -p /tmp/pegaso-kit-vault && tar xzf /tmp/pegaso-kit-vault-wazuh.tgz -C /tmp/pegaso-kit-vault
bash /tmp/pegaso-kit-vault/instalar_copiador.sh
```

Pide **una vez** la clave de `admin` del Indexer (no se guarda) y crea:
- el usuario `pegaso_evidence` del Indexer, con solo lectura de `wazuh-alerts-*`;
- `/etc/pegaso/evidence.env`, el copiador y su temporizador, que queda apagado.

Al final **muestra una vez la clave `X-PEGASO-Token`**: cópiala para el paso 3. Si la pierdes, se puede ver así: `grep TOKEN /etc/pegaso/evidence.env`.

## Paso 3 — n8n en el navegador: credenciales e importación

1. **Credencial de base de datos.** *Credentials → Add credential → Postgres*:
   - Nombre: `PEGASO Evidence (pegaso_evidence)`.
   - Host: el mismo que tu credencial **Postgres account** (ábrela para mirarlo; normalmente `postgres`).
   - Database: `pegaso`; User: `pegaso_evidence`; Password: la del paso 1; Port: `5432`; SSL igual que en *Postgres account*.
   - *Save*. Debe decir que la conexión es correcta.
2. **Credencial de la clave.** *Credentials → Add credential → Header Auth*:
   - Nombre: `PEGASO Evidence Token`.
   - Name: `X-PEGASO-Token`; Value: la clave del paso 2.
   - *Save*.
3. **Importar el workflow.** Crea un workflow nuevo y, en el menú `⋯`, elige *Import from File…* → `Descargas\pegaso-evidence-vault.json`. Debe llamarse **PEGASO - Evidence Vault** y tener 6 nodos más una nota.
4. **Asignar las credenciales.** Abre cada nodo y elige solo la credencial; **no cambies el SQL**:
   - **Pending Webhook** y **Store Webhook**: *Authentication* = Header Auth, credencial `PEGASO Evidence Token`.
   - **Pending Originals**, **Store Originals** y **Store Embedded Discovery Records**: credencial `PEGASO Evidence (pegaso_evidence)`. **No** uses *Postgres account*.
5. Guarda (`Ctrl+S`) y pulsa **Publish / Publicar**.

## Paso 4 — n8n, como root: verificar (no escribe nada)

```text
bash /tmp/pegaso-kit-vault/verificar_vault.sh
```

Pide la clave `X-PEGASO-Token`, que no se muestra. Debe terminar en `EVIDENCE VAULT VERIFICADO`.

## Paso 5 — Wazuh, como root: activar

```text
bash /tmp/pegaso-kit-vault/activar_copiador.sh
```

1. Hace un ensayo con 20 pendientes y no envía nada.
2. Pide `APLICAR`.
3. Copia un primer lote de 50.
4. Enciende el temporizador.

El relleno de los 9 009 tarda unas 1–2 horas, en lotes de 500 cada 5 minutos.

## Seguimiento

- n8n: `bash /tmp/pegaso-kit-vault/estado_vault.sh` (originales por método, pendientes por tipo, intentos fallidos).
- Wazuh: `journalctl -u pegaso-evidence-retriever.service -o cat | grep STATS | tail`.

## Volver atrás

- Apagar el copiador: `systemctl disable --now pegaso-evidence-retriever.timer` (Wazuh).
- Despublicar el workflow en n8n.
- Revertir 008: `008_rollback.sql`, que conserva los intentos si ya hay y **no toca `evidence_original`**.
- Borrar el usuario del Indexer: `DELETE _plugins/_security/api/internalusers/pegaso_evidence`, `.../rolesmapping/pegaso_evidence_read` y `.../roles/pegaso_evidence_read`, con la clave de admin.

Lo que ya está en `evidence_original` no se borra: es append-only por diseño.

## Qué queda fuera (se informa, no se copia)

`evidence_pending_v1` seguirá mostrando como pendientes de tipo `unknown`:
- los 8 eventos de prueba de Discovery;
- el ambiguo 69498;
- 2 eventos sin origen.

Los Discovery `context` con referencia pero sin registro (`wazuh_archive`) aún no se copian; hoy ninguno está vinculado.
