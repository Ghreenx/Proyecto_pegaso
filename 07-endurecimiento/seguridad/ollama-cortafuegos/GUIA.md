# Hardening #2: cerrar Ollama a la LAN (cortafuegos)

Objetivo: que **solo el servidor de n8n (N8N-DB)** pueda llegar al puerto de Ollama (11434), en vez de toda la LAN. Ollama no tiene contraseña nativa, así que el control es el cortafuegos del host. Diseño aprobado: `docs/fase5/hardening-seguridad-diagnostico-y-diseno.md` §2 (D2 = solo cortafuegos).

**Por qué desde N8N-DB:** n8n corre en contenedor; al salir hacia Ollama, Docker enmascara el tráfico con la IP del host de n8n (N8N-DB). Si n8n usara red *host* u otra IP de salida, hay que ajustar `PEGASO_N8N_IP`.

| Modo | Qué hace |
|---|---|
| `revisar` | **Solo lee**: dice si ufw está activo y si 11434 está abierto. No cambia nada |
| `aplicar` | Añade 2 reglas: permitir 11434 desde n8n, denegar 11434 al resto |
| `revertir` | Quita esas 2 reglas |

## Paso 1: revisar (solo lectura)

Servidor de Ollama (RED-INT-C.14), como root:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-cerrar-ollama.tgz pegaso@RED-INT-C.14:/tmp/
```
(el `scp` va en PowerShell, en el PC). Luego, en el servidor de Ollama:
```bash
mkdir -p /tmp/pegaso-kit-cerrar-ollama && tar xzf /tmp/pegaso-kit-cerrar-ollama.tgz -C /tmp/pegaso-kit-cerrar-ollama && bash /tmp/pegaso-kit-cerrar-ollama/cerrar_ollama.sh revisar
```

Me mandas la salida. Lo importante: **¿ufw está ACTIVO o INACTIVO?** De eso depende el paso 2.

## Paso 2: aplicar

### Si ufw está ACTIVO (caso sencillo y seguro)
```bash
bash /tmp/pegaso-kit-cerrar-ollama/cerrar_ollama.sh aplicar
```
Pide **APLICAR** y añade solo las dos reglas de Ollama (no toca SSH ni nada más). Debe terminar con `RESULTADO: OLLAMA CERRADO Y VERIFICADO`.

### Si ufw está INACTIVO (hay que activarlo con cuidado)
Activar un cortafuegos puede **cortar tu sesión SSH**. Por eso el script, estando inactivo, no lo activa solo. Hazlo **con una 2.ª sesión SSH abierta** (o desde la consola física):
```bash
PEGASO_ACTIVAR_UFW=si bash /tmp/pegaso-kit-cerrar-ollama/cerrar_ollama.sh aplicar
```
Primero permite **SSH (22/tcp)**, luego añade las reglas de Ollama, pide **APLICAR-Y-ACTIVAR** y recién ahí activa ufw. Verifica al final.

> Si en tu host SSH no está en el 22, pásalo: `PEGASO_SSH_PORT=2222 PEGASO_ACTIVAR_UFW=si bash …`.

## Comprobar que n8n sigue analizando

Tras aplicar, la IA de respaldo (Ollama) debe seguir respondiendo desde n8n. Una prueba rápida **desde el servidor de n8n** (N8N-DB):
```bash
curl -s -m 10 -o /dev/null -w '%{http_code}\n' http://RED-INT-C.14:11434/api/version
```
Debe dar `200`. Desde cualquier **otra** máquina de la LAN, esa misma consulta ya **no** debería contestar (timeout/rechazo): esa es la prueba de que quedó cerrado.

## Volver atrás
```bash
bash /tmp/pegaso-kit-cerrar-ollama/cerrar_ollama.sh revertir
```
Quita las dos reglas de Ollama (reabre 11434). No desactiva ufw ni quita la regla de SSH; eso, si lo quieres, es una decisión aparte y manual.

## Prueba local

`deploy/test/seguridad/simular_cerrar_ollama.py` (con ufw simulado): ufw activo → añade y verifica; revertir quita; ufw inactivo sin `PEGASO_ACTIVAR_UFW` → no activa nada; ufw inactivo con la variable → permite SSH, añade reglas y activa.
