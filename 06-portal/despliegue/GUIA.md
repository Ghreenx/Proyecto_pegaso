# Guía: portal del analista en producción (Fase 5, etapa 1)

Objetivo: dejar el portal funcionando en **https://PORTAL**, leyendo PostgreSQL del servidor n8n con la cuenta `pegaso_portal` (mínimo privilegio, solo con TLS) y con cuentas de analista con contraseña y segundo factor. Diseño aprobado: `docs/fase5/portal-diagnostico-y-diseno.md`.

| Pieza | Dónde | Qué hace |
|---|---|---|
| Migración 013 | PostgreSQL (n8n) | Vistas del esquema `portal`, tabla de revisiones de la IA y cuenta `pegaso_portal`. **No cambia ni borra nada existente** |
| TLS de PostgreSQL | PostgreSQL (n8n) | Certificado propio para N8N-DB y `ssl=on` **por recarga, sin reiniciar**. n8n sigue conectando igual |
| pg_hba | PostgreSQL (n8n) | `pegaso_portal` solo con TLS y solo a la base `pegaso`. Las demás cuentas no cambian |
| Proxy `pegaso-pg-portal` | Docker (n8n) | Contenedor **nuevo** que publica N8N-DB:5432 y **solo acepta la IP del portal**. No se toca ningún contenedor existente |
| Sensores | Servidor del portal | Suricata y Zeek apagados y deshabilitados. **Sus registros se conservan** |
| Cortafuegos | Servidor del portal | Solo entran SSH (22) y HTTPS (443) |
| Portal y Caddy | Docker (portal) | El portal (usuario sin privilegios, sistema de archivos de solo lectura) y Caddy con HTTPS |

Todas las horas que muestran los scripts son de **Ecuador**. Las contraseñas se ven **una sola vez** en tu pantalla y **no se guardan en ningún archivo**: no las pegues en el chat.

## Paso 0: ¿hay NAT entre las dos redes?

En el **servidor del portal** (PORTAL), como `pegaso`:
```bash
ssh pegaso@N8N-DB 'echo "El servidor n8n me ve como: ${SSH_CLIENT%% *}"'
```
- Si dice **PORTAL**, no hay NAT: en el paso 1 se usa `PORTAL`.
- Si dice otra IP, en el paso 1 se usa **esa** IP, porque el proxy solo dejará pasar esa.

## Paso 1: servidor n8n

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-portal-n8n.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-portal-n8n && tar xzf /tmp/pegaso-kit-portal-n8n.tgz -C /tmp/pegaso-kit-portal-n8n
```
```bash
bash /tmp/pegaso-kit-portal-n8n/aplicar_portal_n8n.sh PORTAL
```

1. Comprueba que la 012 está aplicada y cómo están 013, TLS, pg_hba y el proxy.
2. Hace un respaldo completo con sha256 y ensaya la 013 dentro de una transacción que se deshace.
3. Pide escribir **APLICAR**.
4. Aplica la 013 y sus pruebas, activa TLS (si falla, vuelve solo a `ssl=off`), añade las reglas de pg_hba (si quedan con errores, restaura el anterior) y arranca el proxy.
5. Muestra la **contraseña de `pegaso_portal`**. Cópiala en un lugar seguro: la pide el paso 2.

Resultado al PC (PowerShell):
```bash
scp pegaso@N8N-DB:/tmp/pegaso-portal-n8n-resultado.tgz $env:USERPROFILE\Downloads\
```

## Paso 2: servidor del portal

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-portal-servidor.tgz pegaso@PORTAL:/tmp/
```

Servidor del portal, como root:
```bash
mkdir -p /tmp/pegaso-kit-portal-servidor && tar xzf /tmp/pegaso-kit-portal-servidor.tgz -C /tmp/pegaso-kit-portal-servidor
```
Trae el certificado **público** de PostgreSQL (pide la contraseña de `pegaso` del servidor n8n):
```bash
scp pegaso@N8N-DB:/opt/pegaso-portal-proxy/pegaso-postgres.crt /tmp/pegaso-kit-portal-servidor/
```
```bash
bash /tmp/pegaso-kit-portal-servidor/instalar_portal.sh
```

1. Antes de cambiar nada, prueba el TLS hasta PostgreSQL con ese certificado. Si falla, se para sin tocar nada. La huella del certificado debe coincidir con la del paso 1.
2. Pide la contraseña de `pegaso_portal` (no se ve al pegarla) y luego **APLICAR**.
3. Apaga y deshabilita Suricata y Zeek. Si `zeekctl cron` estaba programado, comenta esa línea y guarda una copia.
4. Activa el cortafuegos, instala Docker, construye la imagen del portal y arranca el portal y Caddy.
5. Comprueba el portal, su conexión a PostgreSQL y el HTTPS.
6. Crea **tu cuenta de analista**: te pide un usuario, tu nombre y dos veces la contraseña (mínimo 12 caracteres). Después muestra la **clave del segundo factor**: añádela en tu aplicación de autenticación (Google Authenticator, Aegis, FreeOTP…).

Resultado al PC (PowerShell):
```bash
scp pegaso@PORTAL:/tmp/pegaso-portal-instalacion.tgz $env:USERPROFILE\Downloads\
```

## Paso 3: entrar

En el navegador del PC: **https://PORTAL**. El certificado lo firma la CA interna de Caddy, así que el navegador avisará la primera vez. Para que no avise, instala en el PC `pegaso-portal-ca.crt`, que viene en el resultado del paso 2, como "entidad de certificación raíz de confianza".

Para más cuentas, en el servidor del portal, como root:
```bash
docker exec -it pegaso-portal python -m app.admin crear USUARIO "Nombre Apellido" analista
```
El mismo comando sirve con `clave`, `totp`, `desactivar`, `activar`, `listar` y `accesos` (ver `portal/README.md`).

## Informe individual de episodio en PDF (2026-11-12)

En la ficha de cada episodio hay dos botones: **PDF**, para uso interno, con IP y nombre del equipo, y **PDF
seudonimizado**, para compartir o para la tesis. En **Informes**, el formulario "Informe individual de un episodio"
pide el número y genera el mismo PDF; la casilla de seudonimizado viene marcada.

El modo seudonimizado (`portal/app/anonimizador.py`) hace tres cosas:

- Cambia las IP internas por el seudónimo de la evaluación (`eval.seudo`). El portal necesita el permiso que da la **030**.
- Si la 030 no está aplicada, usa etiquetas propias del informe (`interna-1`, `interna-2`…). **Nunca muestra la IP.**
- Oculta los dominios internos y el nombre del equipo.

El PDF lo genera `portal/app/informe_episodio_pdf.py`, que necesita `reportlab`, igual que los escenarios.

## Informes de escenarios de prueba (migración 030, 2026-11-12)

En **Informes** aparece la lista de ejecuciones de escenario con un botón **PDF** por fila, y cada ejecución tiene su
página (`/informes/escenarios/<n>`) con **Abrir PDF** y **Descargar PDF**. El PDF se genera en el servidor
(`portal/app/informe_pdf.py`, con `reportlab`), porque el portal no admite JavaScript. Estaciones, equipos y textos van
**sin IP internas**.

1. **Servidor n8n (la base):** aplica la 030, que es aditiva y de solo lectura:
   ```bash
   docker exec -i pegaso-postgres sh -c 'psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso' < 030_portal_escenarios.sql
   ```
2. **Servidor del portal:** hay que reconstruir la imagen, porque cambia `requirements.txt`. `instalar_portal.sh`
   conserva las cuentas, pero **vuelve a poner el segundo factor obligatorio** (`PEGASO_PORTAL_TOTP=1`).

Sin la 030, Informes sigue funcionando y avisa de que falta. Reversión: `030_rollback.sql`.

## Vuelta atrás

- Servidor del portal: `bash revertir_portal.sh` quita los contenedores y conserva las cuentas. Con `--sensores` vuelve a habilitar Suricata y Zeek.
- Servidor n8n: `bash revertir_portal_n8n.sh` quita el proxy y las reglas de pg_hba, y deja `pegaso_portal` sin contraseña. Con `--sin-tls` también apaga TLS, por recarga. La 013 se revierte aparte con `013_rollback.sql`, que se niega si ya hay revisiones de la IA.

## Pruebas locales

`deploy/test/portal/test_kits.py`: 43 de 43 comprobaciones (resultado en `deploy/test/portal/resultados/test_kits.txt`). Simula el kit n8n contra un PostgreSQL desechable, con datos sintéticos: cancelar, aplicar, repetir, restaurar pg_hba con errores, que la contraseña no quede en archivos ni en el log, y revertir dejando pg_hba idéntico. Prueba el TLS del lado del portal contra un PostgreSQL simulado: el certificado del kit, `openssl s_client` y psycopg con `verify-full`, que rechaza otro certificado u otro nombre. También prueba las piezas del kit del portal.

**No probado en local**, porque aquí no hay Docker y el PostgreSQL local no trae TLS: la activación real de TLS por recarga, HAProxy, la imagen del portal y Caddy. Cada kit lo comprueba en el servidor y se para, o vuelve atrás, si algo falla.
