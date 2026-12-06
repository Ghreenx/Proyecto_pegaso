# Guía: el motivo de la TI en el recuadro «Tipo de amenaza / motivo» (todas las fuentes)

Pedido de Leonardo (2026-10-17), al ver el evento 162674 con «reportada por abuso · 66 %» y sin categorías: *«no veo la categoría… por lo menos en tipo de amenaza agregar la categoría»* y *«tiene que servir para todos los IOC, no solo AbuseIPDB… estoy pensando en meter otro»*.

Qué cambia en la ficha del evento:
- **El recuadro «Tipo de amenaza / motivo» se llena para cualquier fuente:**
  - AbuseIPDB: las tres categorías principales con su recuento, por ejemplo «fuerza bruta (contraseñas) (9) · equipo comprometido (9) · escaneo de puertos (2) · y 1 más»;
  - ThreatFox: el tipo de amenaza en español, el malware y las etiquetas, por ejemplo «servidor de mando y control (C2) · malware Cobalt Strike»;
  - URLhaus: la amenaza y las etiquetas.
  
  Al pasar el ratón se ve la explicación y el valor original de la fuente.
- **Los eventos anteriores también se llenan** en cuanto esa IP vuelve a consultarse. Si el evento se guardó sin motivo, se usa la consulta más reciente del indicador y se indica de qué fecha es.
- **Si todavía no hay motivo**, el recuadro dice **«motivo pendiente»** y debajo explica por qué y **cuándo** se volverá a consultar. Es el caso del evento 162674: su consulta es de ayer a las 22:21, anterior a la v2, y vence hoy a las 22:21.

| Pieza | Dónde | Qué hace |
|---|---|---|
| Migración 015 | PostgreSQL (servidor n8n) | Solo reemplaza la vista `portal.evento_ti` y le añade 3 columnas al final (metadata del evento, de la consulta más reciente y cuándo vence). Sirve para **cualquier fuente**. **No toca tablas, datos, n8n ni reglas** |
| Portal | Servidor del portal | Un adaptador por fuente (`portal/app/motivos.py`) y nombres en español en el glosario |

**Una fuente nueva** solo necesita su adaptador en `portal/app/motivos.py` y sus nombres en el glosario, sin otra migración. Ojo: si la fuente nueva es una **lista de IOC** (como ThreatFox), además hay que decidir cómo entra en Destination Discovery y en las reglas T1–T3 de la prioridad, que hoy solo cuentan ThreatFox y URLhaus. Eso pide su propio diseño.

## Paso 1: migración 015 (servidor n8n)

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-portal-motivo-ti.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-portal-motivo-ti && tar xzf /tmp/pegaso-kit-portal-motivo-ti.tgz -C /tmp/pegaso-kit-portal-motivo-ti
```
```bash
bash /tmp/pegaso-kit-portal-motivo-ti/aplicar_015.sh
```

Hace un respaldo, ensaya la 015 en una transacción que se deshace, pide **APLICAR** y la comprueba. Debe terminar con `RESULTADO: 015 APLICADA Y VERIFICADA`.

## Paso 2: actualizar el portal (servidor del portal)

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-portal-servidor.tgz pegaso@PORTAL:/tmp/
```

Servidor del portal, como root:
```bash
mkdir -p /tmp/pegaso-kit-portal-servidor && tar xzf /tmp/pegaso-kit-portal-servidor.tgz -C /tmp/pegaso-kit-portal-servidor
```
```bash
bash /tmp/pegaso-kit-portal-servidor/instalar_portal.sh
```

Pulsa **Enter** para usar la contraseña ya guardada y escribe **APLICAR**.

Después abre de nuevo el evento 162674. El recuadro debe decir «motivo pendiente», con la fecha. Abre también un evento de una IP que ya consultó la v2, por ejemplo uno con destino 20.99.134.80: el recuadro debe mostrar sus categorías.

Resultado al PC (PowerShell):
```bash
scp pegaso@N8N-DB:/tmp/pegaso-015-aplicar-resultado.tgz $env:USERPROFILE\Downloads\
```

## Volver atrás

Servidor n8n, como root (pide APLICAR; no se pierde ningún dato):
```bash
bash /tmp/pegaso-kit-portal-motivo-ti/aplicar_015.sh revertir
```

El portal nuevo funciona igual sin la 015: solo deja de usar la consulta más reciente.

## Pruebas locales (`deploy/test/abuseipdb/resultados/`)

- `test_015.txt`: 14 de 14 en la migración, su reversión y los permisos.
- `simular_aplicar_015.txt`: 9 de 9 en el script (cancelar, APLICAR, repetir y revertir).
- `test_portal.txt`: 36 de 36 en el portal:
  - el recuadro con AbuseIPDB y con ThreatFox;
  - «motivo pendiente» con su fecha;
  - una fuente sin adaptador;
  - el portal sin la 014 ni la 015.
- Capturas en local: `ficha_96101_motivo_recuadro_local.png` (recuadro con categorías) y `ficha_96104_motivo_pendiente_local.jpg` (motivo pendiente).
