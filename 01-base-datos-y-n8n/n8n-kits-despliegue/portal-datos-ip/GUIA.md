# Guía: los datos de las IP buenas en el portal (migración 017)

Pedido de Leonardo (2026-10-17): que, cuando una IP es buena, sus datos de AbuseIPDB aparezcan en las páginas del portal que ya existen. Diseño aprobado: `docs/fase5/portal-datos-ip.md`.

Qué cambia en el portal:
- **Ficha del evento:** recuadro nuevo «Lo que se sabe de las IP», con una línea por cada IP pública del evento (origen y destino) y por cada fuente:
  - la confianza de abuso con su tramo y el motivo, si lo hay;
  - el uso, el ISP, el dominio y el país;
  - la lista blanca, Tor, los reportes y los nombres del equipo;
  - cuándo se consultó y hasta cuándo vale.

  Con 0 % sale siempre el aviso de que **0 % no quiere decir que sea segura**. Una consulta vencida sale marcada como **vencida**, y una IP sin consulta lo dice. Si el evento ya trae esa fuente en «Inteligencia de amenazas», no se repite.
- **Episodio, tabla de evidencias:** junto a cada IP pública, una etiqueta corta, por ejemplo `0 % · CDN · ISP`. Al pasar el ratón se ve todo.
- **Explorador de eventos:** en el detalle de cada fila, «Lo que se sabe de la IP de destino» (y de origen, si es pública), con la misma etiqueta.
- **Colores de las etiquetas:**
  - verde: 0 %;
  - amarillo: reportes aislados (1–24 %);
  - rojo: 25 % o más, o en una lista de IOC;
  - borde de rayas: consulta vencida.
- **Las IP internas** no se consultan fuera: no llevan nada.
- **Los comentarios** de los reportes (texto de terceros) siguen saliendo solo en los eventos de 25 % o más.

| Pieza | Dónde | Qué hace |
|---|---|---|
| Migración 017 | PostgreSQL (servidor n8n) | Crea la vista `portal.ip_ti`, que solo lee `pegaso_portal`, sin los comentarios. **No toca tablas, datos, n8n ni reglas** |
| Portal | Servidor del portal | `portal/app/ips.py` (una sola consulta por página, solo para IP públicas) y las tres páginas |

## Paso 1: migración 017 (servidor n8n)

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-portal-datos-ip.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-portal-datos-ip && tar xzf /tmp/pegaso-kit-portal-datos-ip.tgz -C /tmp/pegaso-kit-portal-datos-ip
```
```bash
bash /tmp/pegaso-kit-portal-datos-ip/aplicar_017.sh
```

Hace un respaldo, ensaya la 017 en una transacción que se deshace, pide **APLICAR** y la comprueba. Debe terminar con `RESULTADO: 017 APLICADA Y VERIFICADA`. También muestra cuántas IP de AbuseIPDB hay guardadas: con 0 %, de 1 a 24 % y de 25 % o más.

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

Después, en el portal:
1. **Eventos** → busca `fuente:FortiGate` → despliega una fila con un destino público: debe salir «Lo que se sabe de la IP de destino».
2. Abre la ficha de ese evento: debe salir el recuadro «Lo que se sabe de las IP».
3. Abre un episodio: en «Origen → destino» deben salir las etiquetas.

Resultado al PC (PowerShell):
```bash
scp pegaso@N8N-DB:/tmp/pegaso-017-aplicar-resultado.tgz $env:USERPROFILE\Downloads\
```

## Volver atrás

Servidor n8n, como root (pide APLICAR; no se pierde ningún dato):
```bash
bash /tmp/pegaso-kit-portal-datos-ip/aplicar_017.sh revertir
```

El portal nuevo funciona igual sin la 017: no muestra el recuadro ni las etiquetas.

## Pruebas locales (`deploy/test/abuseipdb/resultados/`)

- **`test_017.txt` (20 de 20):**
  - la vista, sus columnas y los permisos;
  - una IP buena, una de reportes aislados vencida y valores con otro formato;
  - el ThreatFox antiguo guardado como «IP:puerto»;
  - el índice, que no salgan los comentarios y la reversión.
- **`simular_aplicar_017.txt` (9 de 9):** el script (cancelar, APLICAR, repetir y revertir).
- **`test_portal_017.txt` (43 de 43):** las 36 pruebas de antes y 7 nuevas:
  - la ficha con una IP buena, una vencida, una sin consulta y un evento que ya trae su TI;
  - las etiquetas del episodio y del explorador;
  - el portal sin la 017.
- **Capturas en local:** `017_ficha_96001_ip_buena_local.png`, `017_ficha_96201_reportes_aislados_vencida_local.png`, `017_ficha_96202_sin_consulta_local.png`, `017_episodio_9201_etiquetas_local.png` y `017_explorador_detalle_ip_local.png`.
