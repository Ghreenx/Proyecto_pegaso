"""Glosario del analista: traduce los códigos y valores internos de PEGASO a lenguaje del analista.

Textos aprobados por Leonardo el 2026-10-16 (docs/fase5/lenguaje-analista-e-ia.md, §2.1 y §5). Los códigos no se quitan:
el portal muestra el código con su nombre, la explicación al pasar el ratón y el valor original entre paréntesis.
La base de datos no cambia. Una prueba comprueba que ningún valor de la base queda sin traducir.
"""
import datetime as dt

from markupsafe import Markup, escape

# Prioridad: código -> (nombre, qué significa, qué hacer). Ninguna equivale a incidente confirmado.
NIVELES = {
    "P4": ("Crítica", "Evidencia sólida de actividad maliciosa con alto impacto posible: equipo crítico inventariado o detección crítica y muy fiable.",
           "Revisar primero"),
    "P3": ("Alta", "Evidencia específica y creíble de actividad maliciosa: alerta IDS de un ataque conocido, contacto permitido con una "
                   "dirección maliciosa conocida o archivo con virus que pudo llegar.", "Revisar pronto"),
    "P2": ("Media", "Actividad sospechosa sin prueba específica: alerta de política o de búsqueda, intento bloqueado hacia una dirección "
                    "maliciosa o antivirus que bloqueó un archivo.", "Investigar"),
    "P1": ("Baja", "Señal débil: comportamiento raro sin confirmar o solo mala reputación.", "Revisar si se repite o si otra detección lo confirma"),
    "P0": ("Informativa", "Nada accionable.", "Solo consulta"),
    "INDETERMINADO": ("Sin datos suficientes", "PEGASO no pudo evaluarlo: faltan datos o la política no tiene regla.", "Revisar a mano"),
}
NOTA_NIVELES = "Ninguna prioridad equivale a incidente confirmado: lo confirma el analista."

# Reglas de la política de prioridad v1: código -> (nombre corto, explicación)
REGLAS = {
    "B1": ("Comportamiento raro, sin confirmar", "El modelo de anomalías (Isolation Forest) vio tráfico poco habitual para ese equipo. "
                                                  "Raro no es malo: solo es una señal débil."),
    "C1": ("Qué cuenta como confirmación", "Solo la correlación técnica del mismo flujo o una relación validada por un analista. "
                                            "Coincidir en el tiempo no basta."),
    "C2": ("Comportamiento raro confirmado", "La anomalía coincide técnicamente con una alerta IDS o de TI de nivel Media o superior."),
    "C3": ("Comportamiento raro que sube una detección", "El modelo de anomalías (Isolation Forest) corrobora una detección por reglas y la sube un "
                                                         "nivel (tope P3). También saca de P1 a P2 una detección en un equipo que el modelo marca como anómalo."),
    "C4": ("Comportamiento raro que rescata lo indeterminado", "El modelo de anomalías sube a P2 una evidencia que se había quedado sin nivel (I5/T5/F9) "
                                                               "cuando él la corrobora. Solo cuenta el modelo; no pasa de P2."),
    "C5": ("Campaña: actor coordinado", "El mismo equipo muestra 3 o más técnicas distintas en ±2 horas. El modelo lo marca como actividad coordinada y sube el episodio a P3."),
    "C6": ("Campaña severa", "4 o más técnicas distintas en ±2 horas (o 3 en un equipo crítico): campaña grave. Sube a Crítica (P4)."),
    "I1": ("Alerta IDS de ataque conocido", "Suricata reconoció una firma específica (malware, explotación, mando y control…) "
                                             "con severidad alta y confianza media o alta."),
    "I2": ("Alerta IDS crítica y muy fiable", "Como I1, con severidad crítica y confianza alta. Puede subir a Crítica (A1)."),
    "I3": ("Alerta IDS de política o búsqueda", "Firma heurística (DNS raro o dinámico, escaneo, búsqueda de amenazas, política) con severidad alta."),
    "I4": ("Alerta IDS informativa", "Severidad informativa o menor."),
    "I5": ("Alerta IDS incompleta", "Le faltan datos a la firma (severidad, confianza o categoría)."),
    "I9": ("Alerta IDS sin regla", "Combinación de categoría y severidad que la política no contempla."),
    "R1": ("Reconocimiento interno", "Una regla local de Suricata o un aviso de escaneo de Zeek vio reconocimiento dentro de la red "
                                     "(barrido de equipos, puertos o servicios). Señal temprana; puede subir si el modelo la corrobora (C3)."),
    "R2": ("Fuerza bruta de credenciales SSH", "Zeek detectó muchos intentos de adivinar la contraseña por SSH (detect-bruteforcing). "
                                               "Es un ataque de credenciales en curso, no un simple escaneo; puede subir a P3 por C3."),
    "T1": ("Contacto con dirección maliciosa conocida", "La dirección está en listas de amenazas (p. ej. ThreatFox) y la conexión "
                                                         "se permitió o se vio la sesión."),
    "T2": ("Intento bloqueado hacia dirección maliciosa", "Dirección en listas de amenazas y el firewall la bloqueó."),
    "T3": ("Dirección maliciosa, resultado desconocido", "Dirección en listas de amenazas, pero no se sabe si hubo conexión."),
    "T4": ("Solo mala reputación", "AbuseIPDB tiene reportes de la dirección, que no está en listas de amenazas."),
    "T5": ("Inteligencia incompleta", "Los datos de TI faltan o no sirven."),
    "T6": ("Listada para otro puerto", "La dirección está listada, pero para un puerto distinto del observado."),
    "V1": ("Antivirus bloqueó un archivo", "El antivirus de FortiGate detectó y bloqueó un archivo, que no llegó al equipo. "
                                            "Sin licencia las firmas no se actualizan: que no haya detección no significa nada."),
    "V2": ("Antivirus detectó sin bloquear", "El archivo pudo llegar al equipo (modo monitor o sin acción). No confirma infección."),
    "F9": ("Fuente sin reglas", "Evidencia de una fuente que la política aún no evalúa (p. ej. tráfico normal del firewall)."),
    "E0": ("Sin evidencia principal", "El episodio no tiene nada accionable."),
    "E1": ("Manda la evidencia más grave", "La prioridad es la de la evidencia más grave; no se suman."),
    "E2": ("Evaluación parcial", "Hay evidencia sin evaluar; se muestra el nivel mínimo seguro."),
    "E3": ("Todo sin evaluar", "Toda la evidencia principal es indeterminada."),
    "A1": ("Alto impacto", "Evidencia Alta en un equipo inventariado como crítico, o detección I2."),
    "A0": ("Impacto desconocido", "Evidencia Alta en un equipo no inventariado: no se inventa su importancia."),
    "X1": ("Actividad autorizada", "Prueba o actividad marcada como autorizada por un analista. Se conserva la prioridad técnica."),
}

# Otros valores: grupo -> (título en la Ayuda, {valor: (nombre, explicación)})
GRUPOS = {
    "evaluacion": ("Evaluación de la prioridad", {
        "completa": ("completa", "Se evaluó toda la evidencia principal."),
        "parcial": ("parcial", "Hay evidencia sin evaluar: el nivel mostrado es el mínimo seguro y podría ser mayor."),
        "indeterminada": ("indeterminada", "No se pudo evaluar ninguna evidencia principal."),
    }),
    "disposicion": ("Disposición", {
        "ninguna": ("ninguna", "Sin marca especial."),
        "actividad_autorizada": ("actividad autorizada", "Prueba o actividad autorizada; la prioridad técnica no cambia (regla X1)."),
    }),
    "criticidad": ("Criticidad del activo", {
        "high": ("alta", "Importancia del equipo según el inventario: alta."),
        "medium": ("media", "Importancia del equipo según el inventario: media."),
        "low": ("baja", "Importancia del equipo según el inventario: baja."),
        "desconocida": ("desconocida", "Equipo no inventariado: no se inventa su importancia."),
    }),
    "papel": ("Papel de la evidencia", {
        "base": ("principal", "Evidencia que decide la prioridad."),
        "support": ("de refuerzo", "Confirma técnicamente a la principal (mismo flujo)."),
        "context": ("de contexto", "Ayuda a entender, pero no decide la prioridad."),
    }),
    "zona_red": ("Zona de red del destino", {
        "p5": ("interno", "Equipo de la red interna vigilada por el sensor."),
        "p14": ("interno (otra red)", "Equipo de otra red interna."),
        "vpn": ("VPN", "Equipo conectado por VPN."),
        "external": ("externo", "Dirección de internet."),
        "unknown": ("desconocida", "No se pudo clasificar la dirección."),
    }),
    "relacion": ("Relación del evento con el episodio", {
        "candidate": ("revisable", "Evento que puede abrir o sostener un episodio."),
        "corroborating": ("corrobora", "Evento que confirma a otro del episodio."),
        "contextual": ("contexto", "Evento que da contexto."),
    }),
    "vinculo": ("Tipo de vínculo", {
        "technical_correlation": ("correlación técnica", "Mismo flujo de red; es la única que cuenta como confirmación (regla C1)."),
        "association": ("asociación", "Mismo dominio DNS o misma clave del episodio."),
        "temporal_coincidence": ("coincidencia en el tiempo", "Mismo equipo y misma ventana de tiempo; no prueba relación."),
    }),
    "base": ("Base de la asociación", {
        "seed": ("evento inicial", "El evento que abrió el episodio."),
        "same_correlation_key": ("misma clave", "Misma clave de correlación (mismo origen, destino y tipo)."),
        "flow_exact": ("mismo flujo", "Mismo flujo de red (mismas IP, puertos y protocolo)."),
        "community_id": ("mismo flujo", "Mismo flujo de red (mismas IP, puertos y protocolo), por su identificador común."),
        "dns_same_domain": ("mismo dominio", "Mismo dominio consultado."),
        "host_time_window": ("mismo equipo y hora", "Mismo equipo en la misma ventana de tiempo."),
        "analyst": ("vinculado por un analista", "Vinculado a mano por un analista."),
        "unclassified": ("sin clasificar", "Sin clasificar."),
    }),
    "ruta": ("Ruta del filtro de entrada", {
        "candidate": ("revisable", "El filtro de entrada lo consideró revisable: puede abrir un episodio."),
        "context": ("contexto", "El filtro de entrada lo guardó solo como contexto."),
    }),
    "relacion_episodios": ("Relaciones entre episodios", {
        "continuation": ("continuación", "Este episodio sigue a otro que se cerró por llegar a su duración máxima."),
        "cross_family_temporal": ("coincidencia con otra fuente", "Otro episodio del mismo equipo, a la misma hora, de otra familia de "
                                                                   "detección. Hay que validarla: no prueba relación."),
    }),
    "estado_relacion": ("Estado de una relación entre episodios", {
        "candidate": ("propuesta", "La sugirió el sistema; falta que un analista la valide o la rechace."),
        "validated": ("validada", "Un analista la confirmó."),
        "rejected": ("rechazada", "Un analista la descartó."),
    }),
    "fuente": ("Fuentes", {
        "FortiGate": ("FortiGate", "El firewall: tráfico permitido o bloqueado, antivirus, control de aplicaciones."),
        "Suricata": ("Suricata", "El IDS: compara el tráfico con firmas de ataques conocidos."),
        "Zeek": ("Zeek", "Registro detallado de conexiones y protocolos (DNS, HTTP, TLS…)."),
        "Isolation Forest": ("Isolation Forest", "Modelo de anomalías de PEGASO: marca tráfico poco habitual para un equipo. "
                                                 "Raro no es lo mismo que malicioso."),
        "Destination Discovery": ("Destination Discovery", "Proceso de PEGASO que compara los destinos de las conexiones con la "
                                                           "inteligencia de amenazas."),
    }),
    "accion": ("Acción del firewall (según técnicos de Fortinet; no es la documentación oficial)", {
        "accept": ("permitida", "Permitida por la política. En TCP, las versiones nuevas escriben «Accept: session closed»."),
        "deny": ("bloqueada", "Bloqueada."),
        "blocked": ("bloqueada", "Bloqueada."),
        "drop": ("bloqueada", "Bloqueada (descartada)."),
        "close": ("permitida y cerrada", "Permitida y cerrada con normalidad: terminó bien."),
        "client-rst": ("cortada por el cliente", "Permitida; el cliente cortó la conexión con un «reset». No es un bloqueo del firewall."),
        "server-rst": ("cortada por el servidor", "Permitida; el servidor cortó la conexión con un «reset». No es un bloqueo del firewall."),
        "ip-conn": ("sin respuesta del destino", "Permitida, pero el destino nunca respondió."),
        "timeout": ("tiempo agotado", "La sesión quedó sin actividad hasta el límite de tiempo. No prueba ni bloqueo ni conexión."),
        "pass": ("dejada pasar", "Dejada pasar (p. ej. antivirus en modo monitor)."),
    }),
    "ti_estado": ("Resultado de la inteligencia de amenazas", {
        "positive_ti": ("en lista de amenazas", "La dirección está en una lista de amenazas (ThreatFox o URLhaus)."),
        "reputation_signal": ("reportes en AbuseIPDB", "AbuseIPDB tiene reportes de esa IP. Cuánto pesan lo dice su confianza de abuso "
                                                        "(de 0 a 100 %); no es la prioridad de PEGASO."),
        "no_negative_reputation": ("sin reportes", "AbuseIPDB no tiene reportes de esa IP. No prueba que sea segura."),
        "known_unclassified": ("sin clasificar", "Hay datos de TI que PEGASO no sabe interpretar."),
        "lookup_unavailable": ("consulta no disponible", "No se pudo consultar la fuente; no se asigna reputación."),
        "deferred_rate_limit": ("consulta aplazada", "No se consultó AbuseIPDB por su límite diario; no se asigna reputación."),
    }),
    "ti_veredicto": ("Veredicto de una fuente de TI", {
        "listed": ("listado", "La dirección está en una lista de amenazas."),
    }),
    "ti": ("Inteligencia de amenazas: términos", {
        "IOC": ("IOC", "Indicador de compromiso: IP, dominio, URL o archivo que una fuente asocia con actividad maliciosa."),
        "ThreatFox": ("ThreatFox", "Lista de abuse.ch con IOC de malware. PEGASO la carga cada 6 horas."),
        "URLhaus": ("URLhaus", "Lista de abuse.ch con URL maliciosas. PEGASO la carga cada 6 horas."),
        "AbuseIPDB": ("AbuseIPDB", "Base de reportes de la comunidad sobre IP. Su puntuación (0–100) es la confianza de abuso según esos "
                                   "reportes; no es la prioridad de PEGASO."),
        "lista blanca de AbuseIPDB": ("lista blanca de AbuseIPDB", "AbuseIPDB tiene la IP entre sus direcciones de confianza (p. ej. grandes "
                                                                  "servicios): aunque tenga reportes, su confianza de abuso es 0."),
        "usuarios que reportan": ("usuarios que reportan", "Cuántas personas u organizaciones distintas enviaron esos reportes. Muchos "
                                                          "reportes de un solo usuario pesan menos que de muchos."),
        "ip:port": ("ip:puerto", "La lista señala la dirección solo para un puerto concreto."),
    }),
    # AbuseIPDB (aprobado por Leonardo el 2026-10-16, docs/fase5/abuseipdb-motivo-y-cupo.md: A8 en §2.3 y A0 en §2.2)
    "abuseipdb_confianza": ("Confianza de abuso de AbuseIPDB, por tramos", {
        "0": ("sin reportes", "AbuseIPDB no tiene reportes recientes de esa IP, o la tiene en su lista blanca. No prueba que sea segura."),
        "1–24": ("reportes aislados", "AbuseIPDB tiene pocos reportes o poco fiables de esa IP. Por sí solo no indica nada."),
        "25–74": ("reportada por abuso", "Varios reportes recientes. Mirar los motivos y el contexto."),
        "75–100": ("mala reputación", "Muchos reportes de muchos usuarios. Sigue sin ser la prioridad de PEGASO."),
    }),
    # Motivo de las listas de IOC (portal/app/motivos.py): tipo de amenaza de ThreatFox y de URLhaus
    "ti_tipo_amenaza": ("Tipo de amenaza según las listas de IOC", {
        "botnet_cc": ("servidor de mando y control (C2)", "Servidor desde el que se controla malware o una botnet (ThreatFox)."),
        "payload_delivery": ("distribución de malware", "Sitio o servidor que entrega malware a los equipos (ThreatFox)."),
        "payload": ("archivo de malware", "Muestra o archivo de malware (ThreatFox)."),
        "cc_skimming": ("robo de tarjetas (skimming)", "Código o servidor que roba datos de tarjetas en tiendas web (ThreatFox)."),
        "malware_download": ("descarga de malware", "Dirección que sirve malware para descargar (URLhaus)."),
    }),
    # Motivo de los reportes (A4/A5): las 23 categorías de https://www.abuseipdb.com/categories, consultadas el 2026-10-16
    "abuseipdb_categoria": ("Categorías de los reportes de AbuseIPDB (motivo)", {
        "1": ("compromiso de DNS", "Alteración de registros DNS para redirigir a otro sitio."),
        "2": ("envenenamiento de DNS", "Falsificación de la caché de un servidor DNS."),
        "3": ("pedidos fraudulentos", "Pedidos o compras fraudulentas."),
        "4": ("ataque DDoS", "Participa en ataques de denegación de servicio, normalmente como parte de una botnet."),
        "5": ("fuerza bruta contra FTP", "Intentos de adivinar contraseñas de FTP."),
        "6": ("ping de la muerte", "Paquetes IP sobredimensionados."),
        "7": ("phishing", "Sitios o correos que suplantan a otro para robar datos."),
        "8": ("fraude de VoIP", "Fraude en telefonía por internet."),
        "9": ("proxy abierto", "Proxy o relé abierto, o nodo de salida de Tor."),
        "10": ("spam web", "Spam en comentarios, foros o referencias HTTP."),
        "11": ("spam de correo", "Correo basura, adjuntos infectados o phishing por correo."),
        "12": ("spam en blogs", "Spam en comentarios de blogs."),
        "13": ("IP de VPN", "Dirección de una VPN. Suele acompañar a otras categorías."),
        "14": ("escaneo de puertos", "Busca puertos abiertos y servicios vulnerables."),
        "15": ("intrusión", "Intentos de intrusión (hacking)."),
        "16": ("inyección SQL", "Intentos de inyección SQL."),
        "17": ("suplantación del remitente", "Falsifica el remitente del correo."),
        "18": ("fuerza bruta (contraseñas)", "Intentos de adivinar contraseñas en webs o servicios como SSH, FTP, SIP, SMTP o RDP."),
        "19": ("bot web abusivo", "Robot que copia contenido o no respeta robots.txt."),
        "20": ("equipo comprometido", "Probablemente infectado y usado para otros ataques o para alojar contenido malicioso; "
                                      "su dueño puede no saberlo."),
        "21": ("ataque a aplicación web", "Sondeo o explotación de aplicaciones web (WordPress, phpMyAdmin…)."),
        "22": ("abuso de SSH", "Abuso de SSH. Suele ir con otras categorías."),
        "23": ("ataque a dispositivos IoT", "Ataque dirigido a dispositivos del «internet de las cosas»."),
    }),
    "abuseipdb_uso": ("Tipo de uso de la IP según AbuseIPDB", {
        "Commercial": ("empresa", "Red de una empresa."),
        "Organization": ("organización", "Red de una organización."),
        "Government": ("gobierno", "Red de un organismo público."),
        "Military": ("militar", "Red militar."),
        "University/College/School": ("centro educativo", "Universidad, instituto o escuela."),
        "Library": ("biblioteca", "Red de una biblioteca."),
        "Content Delivery Network": ("red de distribución de contenidos (CDN)", "Servidores que reparten contenido de muchos sitios web; "
                                                                               "la misma IP la comparten muchos clientes."),
        "Fixed Line ISP": ("proveedor de internet fijo", "Conexión de un hogar u oficina."),
        "Mobile ISP": ("proveedor de internet móvil", "Conexión de un teléfono o módem móvil."),
        "Data Center/Web Hosting/Transit": ("centro de datos o alojamiento", "Servidores en la nube o de alojamiento web; cualquiera puede "
                                                                           "alquilarlos, para usos legítimos o no."),
        "Search Engine Spider": ("robot de buscador", "Robot que recorre la web para un buscador."),
        "Reserved": ("reservada", "Dirección reservada, no asignada a nadie."),
    }),
}
# Grupos que no salen de la base (solo se explican en la Ayuda)
SOLO_AYUDA = {"ti", "abuseipdb_confianza"}
UMBRAL_ABUSEIPDB = 25   # A7: Discovery v2 solo crea el evento «reportes en AbuseIPDB» desde esta confianza


def entrada(grupo, valor):
    """(nombre, explicación) o None si el valor no está en el glosario."""
    if valor is None:
        return None
    return GRUPOS[grupo][1].get(str(valor))


def termino(grupo, valor, vacio="—"):
    """HTML: el nombre del valor con su explicación y el valor original al pasar el ratón. Si no está, el valor tal cual."""
    if valor is None or valor == "":
        return vacio
    e = entrada(grupo, valor)
    if e is None:
        return escape(valor)
    nombre, explicacion = e
    titulo = explicacion if nombre == str(valor) else f"{explicacion} (valor original: {valor})"
    return Markup('<span class="termino" title="{}">{}</span>').format(titulo, nombre)


def tramo_abuseipdb(puntuacion):
    """Clave del tramo de confianza de abuso de AbuseIPDB (A8), o None si la puntuación no es un número de 0 a 100."""
    try:
        valor = float(str(puntuacion).strip())
    except (TypeError, ValueError):
        return None
    if not 0 <= valor <= 100:
        return None
    if valor == 0:
        return "0"
    return "1–24" if valor < UMBRAL_ABUSEIPDB else "25–74" if valor < 75 else "75–100"


def confianza_abuseipdb(puntuacion):
    """HTML: «reportes aislados · 1 %», con la explicación del tramo al pasar el ratón. Sin número válido: el valor tal cual."""
    tramo = tramo_abuseipdb(puntuacion)
    if tramo is None:
        return escape(puntuacion) if puntuacion not in (None, "") else "—"
    nombre, explicacion = GRUPOS["abuseipdb_confianza"][1][tramo]
    texto = f"{float(puntuacion):g}".replace(".", ",")
    return Markup('<span class="termino" title="{}">{} · {} %</span>').format(
        f"Confianza de abuso según AbuseIPDB: {texto} de 100 (tramo {tramo}). {explicacion}", nombre, texto)


def motivos_abuseipdb(categorias):
    """Recuento por categoría de AbuseIPDB ({"14": 3, ...}) -> [(nombre, explicación, reportes, id)], de más a menos reportes."""
    if not isinstance(categorias, dict):
        return []
    filas = []
    for clave, n in categorias.items():
        clave = str(clave)
        if not clave.isdigit() or isinstance(n, bool) or not isinstance(n, int) or n < 1:
            continue
        nombre, explicacion = GRUPOS["abuseipdb_categoria"][1].get(
            clave, (f"categoría {clave} (desconocida)", "AbuseIPDB usa una categoría que PEGASO todavía no tiene en su lista."))
        filas.append((nombre, explicacion, n, clave))
    return sorted(filas, key=lambda f: (-f[2], int(f[3])))


def comentarios_abuseipdb(lista, maximo=5):
    """Últimos comentarios guardados en la caché (texto de terceros, NO fiable) -> [{hora, categorias, pais, texto}].
    Solo se aceptan los campos esperados; el texto se muestra siempre escapado (nunca con |safe)."""
    if not isinstance(lista, list):
        return []
    out = []
    for c in lista[:maximo]:
        if not isinstance(c, dict) or not isinstance(c.get("comment"), str) or not c["comment"].strip():
            continue
        try:
            hora = dt.datetime.fromisoformat(str(c.get("reported_at")).replace("Z", "+00:00"))
            hora = hora if hora.tzinfo else None
        except ValueError:
            hora = None
        cats = [x for x in (c.get("categories") or []) if isinstance(x, int) and not isinstance(x, bool)] if isinstance(c.get("categories"), list) else []
        pais = c.get("reporter_country") if isinstance(c.get("reporter_country"), str) and len(c["reporter_country"]) == 2 else None
        out.append({"hora": hora, "pais": pais, "texto": c["comment"][:250],
                    "categorias": [GRUPOS["abuseipdb_categoria"][1].get(str(x), (f"categoría {x}", ""))[0] for x in cats]})
    return out


def nivel(codigo, extra=""):
    """HTML: la etiqueta de prioridad «P3 · Alta», con su significado y qué hacer al pasar el ratón."""
    if not codigo:
        return Markup('<span class="prio p-na" title="Este episodio todavía no tiene una evaluación de prioridad.">sin evaluar</span>')
    datos = NIVELES.get(codigo)
    if datos is None:
        return Markup('<span class="prio p-na">{}</span>').format(codigo)
    nombre, significado, hacer = datos
    return Markup('<span class="prio p-{}" title="{} Qué hacer: {}. {}">{} · {}</span>').format(
        codigo.lower(), significado, hacer.lower(), NOTA_NIVELES, codigo, nombre)


def regla(codigo, completa=False):
    """HTML: «I3 · Alerta IDS de política o búsqueda» (o solo «I3» con el nombre en el title si completa=False)."""
    datos = REGLAS.get(codigo)
    if datos is None:
        return escape(codigo)
    nombre, explicacion = datos
    if completa:
        return Markup('<span class="termino" title="{}">{} · {}</span>').format(explicacion, codigo, nombre)
    return Markup('<span class="termino" title="{}: {}">{}</span>').format(nombre, explicacion, codigo)


def reglas(lista):
    """HTML para una lista de reglas «A0,I1» (bandeja): cada código con su nombre en el title."""
    if not lista:
        return "—"
    codigos = [c.strip() for c in str(lista).split(",") if c.strip()]
    return Markup(", ").join(regla(c) for c in codigos)


# Características del Isolation Forest (16 medidas por equipo y ventana de 5 min): clave -> (nombre, explicación, grupo, relevante_para_ataque).
# El dato vive en extensions.behavioral.features; la vista portal.evento_anomalia lo expone (migración 018). Sirve para mostrar POR QUÉ es anómala.
CARACTERISTICAS_ANOMALIA = {
    "connection_count":        ("Conexiones en total", "Cuántas conexiones hizo el equipo en esos 5 minutos.", "actividad", False),
    "p5_connections":          ("Conexiones internas", "Conexiones hacia equipos de la red interna.", "actividad", False),
    "external_connections":    ("Conexiones externas", "Conexiones hacia internet.", "actividad", False),
    "unique_dst_ips":          ("Destinos distintos", "A cuántas direcciones IP distintas se conectó.", "destinos", True),
    "unique_dst_ports":        ("Puertos distintos", "A cuántos puertos distintos se conectó. Muchos puertos sugieren un escaneo.", "destinos", True),
    "unique_p5_dst_ips":       ("Destinos internos distintos", "Equipos internos distintos a los que se conectó.", "destinos", True),
    "unique_external_dst_ips": ("Destinos externos distintos", "Direcciones de internet distintas a las que se conectó.", "destinos", False),
    "tcp_s0_count":            ("Intentos sin respuesta (S0)", "Conexiones TCP que nunca completaron. Muchas sugieren escaneo o fuerza bruta.", "fallidos", True),
    "p5_tcp_s0_count":         ("Intentos internos sin respuesta", "Conexiones TCP a equipos internos que no completaron.", "fallidos", True),
    "unique_p5_s0_dst_ips":    ("Equipos internos sin respuesta", "Equipos internos distintos a los que intentó conectarse sin éxito.", "fallidos", True),
    "unique_p5_s0_dst_ports":  ("Puertos internos sin respuesta", "Puertos internos distintos que intentó sin éxito. Patrón típico de escaneo.", "fallidos", True),
    "external_tcp_s0_count":   ("Intentos externos sin respuesta", "Conexiones TCP a internet que no completaron.", "fallidos", True),
    "bytes_out":               ("Bytes enviados", "Volumen de datos que envió el equipo.", "volumen", False),
    "bytes_in":                ("Bytes recibidos", "Volumen de datos que recibió el equipo.", "volumen", False),
    "packets_out":             ("Paquetes enviados", "Número de paquetes que envió.", "volumen", False),
    "packets_in":              ("Paquetes recibidos", "Número de paquetes que recibió.", "volumen", False),
}
GRUPOS_CARACTERISTICAS = [
    ("actividad", "Actividad"),
    ("destinos", "Destinos y puertos"),
    ("fallidos", "Intentos sin respuesta (S0)"),
    ("volumen", "Volumen"),
]


def caracteristicas_anomalia(features):
    """Las características del Isolation Forest, agrupadas y en lenguaje del analista, para el detalle del evento.
    Devuelve [{'titulo', 'filas': [{'nombre', 'explicacion', 'valor', 'resaltar'}, ...]}, ...]; solo las presentes.
    'resaltar' marca las medidas que suelen indicar escaneo o fuerza bruta cuando su valor es mayor que cero."""
    if not isinstance(features, dict):
        return []
    grupos = []
    for clave_grupo, titulo in GRUPOS_CARACTERISTICAS:
        filas = []
        for clave, (nombre, explicacion, grupo, atacar) in CARACTERISTICAS_ANOMALIA.items():
            if grupo != clave_grupo or clave not in features:
                continue
            valor = features.get(clave)
            try:
                num = int(float(valor))
            except (TypeError, ValueError):
                num = None
            filas.append({"nombre": nombre, "explicacion": explicacion,
                          "valor": num if num is not None else valor,
                          "resaltar": bool(atacar and isinstance(num, int) and num > 0)})
        if filas:
            grupos.append({"titulo": titulo, "filas": filas})
    return grupos


def _num_rareza(puntuacion):
    try:
        return float(puntuacion)
    except (TypeError, ValueError):
        return None


def rareza(puntuacion, percentil=None):
    """Texto honesto de la puntuación de la anomalía: valor redondeado, posición frente al umbral 0,50 (del propio
    método Isolation Forest) y, si se tiene, el percentil calculado con los datos de producción. Nunca inventa niveles."""
    v = _num_rareza(puntuacion)
    if v is None:
        return escape(puntuacion) if puntuacion not in (None, "") else "—"
    partes = ["{:.2f} de 1".format(v).replace(".", ",")]
    partes.append("por encima del umbral 0,50 (se marcó)" if v >= 0.5 else "por debajo del umbral 0,50")
    p = _num_rareza(percentil)
    if p is not None:
        partes.append("más rara que el {:g} % de las anomalías registradas".format(p))
    titulo = ("Puntuación de rareza del modelo Isolation Forest (Liu et al., 2008). El umbral 0,50 viene del propio "
              "método (contamination=auto). Mide rareza frente a lo normal de la red, no peligro.")
    return Markup('<span class="termino" title="{}">{}</span>').format(titulo, " · ".join(partes))


def nivel_rareza(percentil):
    """Palabra de nivel RELATIVA a las demás anomalías, a partir del percentil (dato propio). None si no hay percentil."""
    p = _num_rareza(percentil)
    if p is None:
        return None
    if p >= 90:
        return "rareza muy alta"
    if p >= 70:
        return "rareza alta"
    if p >= 40:
        return "rareza media"
    return "rareza baja"


def rareza_corta(puntuacion, percentil=None):
    """Versión breve para la ficha: «0,64 · bastante rara» (el nivel sale del percentil, no del número suelto).
    Sin percentil, cae a «0,64 · por encima del umbral». Todo el detalle va al pasar el ratón."""
    v = _num_rareza(puntuacion)
    if v is None:
        return escape(puntuacion) if puntuacion not in (None, "") else "—"
    val = "{:.2f}".format(v).replace(".", ",")
    nivel = nivel_rareza(percentil)
    if nivel is not None:
        detalle = "más rara que el {:g} % de las anomalías registradas".format(_num_rareza(percentil))
    else:
        nivel = "por encima del umbral" if v >= 0.5 else "por debajo del umbral"
        detalle = "umbral 0,50"
    titulo = ("Rareza {} de 1. {} (umbral 0,50 del método Isolation Forest, Liu et al. 2008). "
              "Mide rareza, no peligro.").format(val, detalle)
    return Markup('<span class="termino" title="{}">{} · {}</span>').format(titulo, val, nivel)


def escala_rareza(puntuacion):
    """Gráfico SVG en línea (sin JavaScript, respeta la CSP del portal) con la escala de rareza 0–1, el umbral 0,50
    y el marcador en la puntuación del evento. La posición se recorta a [0, 1]; el número mostrado es el real.
    Devuelve '' si la puntuación no es un número."""
    v = _num_rareza(puntuacion)
    if v is None:
        return ""
    vc = 0.0 if v < 0 else 1.0 if v > 1 else v          # recorte solo para dibujar
    x = 10 + vc * 300                                    # 0 -> x=10, 1 -> x=310
    et = "{:.2f}".format(v).replace(".", ",")
    svg = (
        '<svg class="rareza" viewBox="0 0 320 64" role="img" '
        'aria-label="Escala de rareza de 0 a 1; umbral en 0,5; este evento en {et}">'
        '<rect x="10" y="30" width="150" height="14" rx="3" fill="#eef1f5" stroke="#d9dde5"/>'
        '<rect x="160" y="30" width="150" height="14" rx="3" fill="#fff4ce" stroke="#f0d58c"/>'
        '<line x1="160" y1="24" x2="160" y2="50" stroke="#5b6475" stroke-width="1.5" stroke-dasharray="4 3"/>'
        '<text x="160" y="20" text-anchor="middle" font-size="11" fill="#5b6475">umbral 0,5</text>'
        '<polygon points="{xa},22 {xb},22 {xc},34" fill="#1f4e79"/>'
        '<line x1="{xc}" y1="22" x2="{xc}" y2="46" stroke="#1f4e79" stroke-width="2"/>'
        '<text x="{xc}" y="15" text-anchor="middle" font-size="12" font-weight="700" fill="#1f4e79">{et}</text>'
        '<text x="10" y="60" text-anchor="middle" font-size="10" fill="#5b6475">0</text>'
        '<text x="160" y="60" text-anchor="middle" font-size="10" fill="#5b6475">0,5</text>'
        '<text x="310" y="60" text-anchor="middle" font-size="10" fill="#5b6475">1</text>'
        '</svg>'
    ).format(et=et, xa=round(x - 6, 1), xb=round(x + 6, 1), xc=round(x, 1))
    return Markup(svg)


def destinos_corto(destinos, n=3):
    """Resumen breve de los destinos para la ficha: «ip (conns), ip (conns) +N». Vacío si no hay."""
    if not isinstance(destinos, list) or not destinos:
        return ""
    partes = []
    for d in destinos[:n]:
        if isinstance(d, dict) and d.get("ip"):
            conns = d.get("conns")
            partes.append("{} ({})".format(d["ip"], conns) if conns is not None else str(d["ip"]))
    extra = len(destinos) - len(partes)
    texto = ", ".join(partes) + (" +{}".format(extra) if extra > 0 else "")
    return escape(texto)


def qr_svg(data):
    """SVG del código QR de un enlace otpauth (segundo factor). Sin JavaScript; respeta la CSP. '' si no se puede."""
    if not data:
        return ""
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return ""
    img = qrcode.make(str(data), image_factory=qrcode.image.svg.SvgPathImage, box_size=9, border=2)
    return Markup(img.to_string().decode("utf-8"))
