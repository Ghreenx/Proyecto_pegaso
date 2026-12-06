# Kit del normalizador: destinos y puertos de la anomalía (Parte 2, Wazuh)

Actualiza el **normalizador** del servidor de Wazuh/pipeline para que pase los **destinos** y **puertos** de la anomalía a `extensions.behavioral` (de ahí los lee el portal). Se instala **sobre la versión v1.1** y reinicia `pegaso-pipeline` unos segundos.

## Qué incluye

| Archivo | Para qué |
|---|---|
| `pegaso_normalizer.py` | El normalizador nuevo (añade `destinos` y `puertos` al bloque behavioral) |
| `instalar_normalizador.sh` | Comprobaciones, respaldo, `APLICAR`, sustitución, reinicio y revisión de 60 s (restaura solo si falla) |

## Cómo se aplica

En el **servidor de Wazuh/pipeline**, como root:

```bash
mkdir -p /tmp/kitnorm && tar xzf pegaso-kit-normalizador-anomalia.tgz -C /tmp/kitnorm && bash /tmp/kitnorm/instalar_normalizador.sh
```

Comprueba que lo instalado es la v1.1, hace respaldo, sustituye el archivo, reinicia `pegaso-pipeline` y lo vigila 60 s; si hay un error (Traceback) o el servicio se para, **restaura la versión anterior y reinicia solo**. Debe terminar en `NORMALIZADOR ACTUALIZADO`.

## Orden del despliegue de la Parte 2

1. Migración 020 (n8n). 2. NDR (sensor). 3. **Este normalizador (Wazuh)**. 4. Portal. El dato solo se verá en anomalías nuevas.
