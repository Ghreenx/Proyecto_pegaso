# Guía: carga programada de IOC (ThreatFox y URLhaus)

**Problema** (revisión del 2026-10-16, `deploy/auditoria/ti/resultados/2026-10-16`): el gestor de feeds se ejecutó **una sola vez**, el 2026-10-12, y no hay nada programado. Los IOC de ThreatFox vencen a las 48 horas y los de URLhaus a las 24, y Destination Discovery solo usa los vigentes. Por eso, desde el 2026-10-14, ningún destino coincide con esas fuentes, las reglas T1, T2 y T3 no se aplican, y todas las IP van a AbuseIPDB.

**Solución:** un temporizador de systemd que ejecuta el gestor de feeds cada 6 horas.
- Descarga ThreatFox de los **últimos 7 días** (decisión de Leonardo: "vamos con la A", con la opción recomendada) y URLhaus (`recent.json`).
- El gestor solo **añade o actualiza** IOC: nunca borra.
- Un bloqueo (`flock`) impide dos cargas a la vez.
- Si el servidor estaba apagado, la carga perdida se hace al arrancar.
- El registro se ve con `journalctl -u pegaso-ti-feed`.

## Pasos

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-carga-ti.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-carga-ti && tar xzf /tmp/pegaso-kit-carga-ti.tgz -C /tmp/pegaso-kit-carga-ti
```
```bash
bash /tmp/pegaso-kit-carga-ti/programar_ti.sh
```

1. Comprueba lo necesario y que la clave de abuse.ch está, sin mostrarla.
2. Hace una descarga de prueba sin escribir en la base. Si falla, se para sin cambiar nada.
3. Hace un respaldo de la tabla `threat_intelligence` en `/root/pegaso-backups`.
4. Pide **APLICAR**.
5. Instala el gestor en `/opt/pegaso-ti` y el servicio y el temporizador, validados por systemd.
6. Hace la **primera carga** y comprueba que vuelve a haber IOC vigentes. Solo entonces activa el temporizador.

Debe terminar con `RESULTADO: CARGA DE IOC PROGRAMADA` y la hora de la próxima carga.

Resultado al PC (PowerShell):
```bash
scp pegaso@N8N-DB:/tmp/pegaso-programar-ti.tgz $env:USERPROFILE\Downloads\
```

Para comprobarlo más tarde, en el servidor n8n, como root (solo lee):
```bash
bash /tmp/pegaso-kit-revision-ti/revisar_ti.sh
```

## Vuelta atrás

```bash
bash /tmp/pegaso-kit-carga-ti/revertir_ti.sh
```

Quita el temporizador y el servicio. Los IOC cargados vencen solos.

## Pruebas locales

`deploy/test/ti-feeds/resultados/simular_programar_ti.txt`: 13 de 13. Cubre cancelar, descarga de prueba fallida, systemd que rechaza la unidad, primera carga fallida (el temporizador no se activa), todo correcto y vuelta atrás. También comprueba que la clave nunca aparece.

**No probado en local:** systemd y la descarga real, porque aquí no hay ni una ni otra. El kit las comprueba en el servidor y se para si fallan.
