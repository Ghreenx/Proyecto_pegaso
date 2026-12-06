# Portal del analista (Fase 5, etapa 1)

Diseño aprobado por Leonardo el 2026-10-16: `docs/fase5/portal-diagnostico-y-diseno.md`.

Aplicación web pequeña (Python: FastAPI y plantillas Jinja2, sin JavaScript) que va en una **VM propia**. Lee PEGASO **solo a través de las vistas del esquema `portal`** (migración `n8n/db/013_portal_v1.sql`), con la cuenta de base de datos `pegaso_portal`. Esa cuenta no puede leer las tablas internas, y en las tablas de decisión solo puede **añadir** filas.

## Pantallas

| Pantalla | Qué muestra |
|---|---|
| Episodios (bandeja) | Por defecto los P2 o más, ordenados P4 → P2. Filtros por prioridad, estado del caso, host, "IA sin revisar" y "pruebas autorizadas" (ocultas por defecto) |
| Episodio | La prioridad v1 **con sus reglas explicadas**; la evaluación de la IA con sus avisos y su revisión; la evidencia con su papel, tipo de vínculo, regla y nivel; las relaciones y el historial |
| Descubrir eventos | Como el Discover de Wazuh, pero sobre **todos los eventos normalizados** (estén o no en un caso, sin el ruido que PEGASO descarta). Tiene barra de búsqueda tipo DQL (`ip:RED-INT-C.23 accion:blocked -ruta:context firma:*MALWARE*`), rango de tiempo y **histograma** (cada barra acota el rango). Muestra los valores más frecuentes por campo y **filas desplegables** con todos los campos, con botones **+/−** para filtrar o excluir. Exporta a CSV hasta 5 000 eventos |
| Evento | Ficha completa: red y NAT, detección, TI (proveedor, veredicto, tipo de amenaza y malware), episodios y **original de la caja fuerte con su sha256 comprobado** |

Decisiones del perfil **analista**, firmadas con su usuario y solo añadiendo filas:
- estado del caso, con motivo obligatorio para resolver, cerrar o reabrir;
- conclusión, con eventos citados que se comprueba que son del episodio;
- confirmar o rechazar un vínculo;
- validar o rechazar una relación;
- **revisión de la evaluación de la IA** (aprobada, por corregir o rechazada), con una corrección opcional para el banco de ejemplos.

El perfil **lector** solo consulta.

## Seguridad

- **Cuentas:**
  - son propias del portal y se guardan en SQLite en la VM; la base de PEGASO no guarda credenciales;
  - contraseña con Argon2id (mínimo 12 caracteres);
  - **segundo factor TOTP obligatorio**, sin reutilizar códigos;
  - bloqueo de la cuenta tras 5 fallos (15 minutos) y límite de intentos por IP;
  - registro de accesos.
- **Sesión:**
  - cookie firmada `HttpOnly`, `SameSite=Strict` y `Secure` con HTTPS;
  - se cierra tras 30 minutos sin actividad y tras 8 horas en total.
- **Formularios:** token CSRF en todos.
- **Cabeceras:**
  - CSP estricta (`script-src 'none'`), `X-Frame-Options DENY`, `nosniff` y `no-store`;
  - HSTS con HTTPS.
- Todo el texto se escapa al mostrarlo.

## Cuentas (en la consola de la VM)

```text
python -m app.admin crear USUARIO "Nombre" analista|lector
python -m app.admin clave USUARIO
python -m app.admin totp USUARIO
python -m app.admin desactivar|activar USUARIO
python -m app.admin listar
python -m app.admin accesos 50
```

## Pruebas locales

Con el PostgreSQL local de pruebas en marcha (el mismo de las migraciones):

```text
PEGASO_TEST_PSQL=<ruta de psql> PEGASO_TEST_PORT=55432 python -m pytest portal/tests -q
```

- La batería prepara la base con `deploy/test/portal/test_013.py` y recorre la aplicación real como `pegaso_portal`.
- Resultado actual: 29/29 (`deploy/test/portal/resultados/test_portal.txt`).
- Para verlo en el navegador: `deploy/test/portal/servidor_local.py`, en `http://127.0.0.1:8780`, con una cuenta de demostración.

## Pendiente (requiere la IP de la VM del portal)

1. Kit para aplicar 013 en producción.
2. Conexión segura desde la VM: proxy en el servidor n8n hacia una sola IP, SSL de PostgreSQL y contraseña de `pegaso_portal`.
3. Instalación en la VM: Caddy con HTTPS y el portal con Docker Compose.
