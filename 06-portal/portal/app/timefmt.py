"""Horas: se guardan en UTC y se muestran en Ecuador (UTC-5, sin horario de verano) con el UTC al lado."""
import datetime as dt

ECUADOR = dt.timezone(dt.timedelta(hours=-5), "Ecuador")


def ecuador(value, seconds=True):
    if not value:
        return "—"
    return value.astimezone(ECUADOR).strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M")


def utc(value):
    if not value:
        return ""
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def start_of_day(date_text):
    """'AAAA-MM-DD' (fecha de Ecuador) -> inicio de ese día en hora de Ecuador."""
    d = dt.date.fromisoformat(date_text)
    return dt.datetime(d.year, d.month, d.day, tzinfo=ECUADOR)


def duration(seconds):
    """Duración exacta y legible para informes: 45 s, 3 min 12 s, 1 h 05 min (None -> «—»)."""
    if seconds is None:
        return "—"
    s = int(round(seconds))
    sign = "-" if s < 0 else ""
    s = abs(s)
    if s < 60:
        return f"{sign}{s} s"
    if s < 3600:
        return f"{sign}{s // 60} min {s % 60:02d} s"
    return f"{sign}{s // 3600} h {(s % 3600) // 60:02d} min"


def interval(delta):
    """Duración legible para el histograma: 30 min, 2 h, 1 día."""
    if not delta:
        return ""
    minutes = int(delta.total_seconds() // 60)
    if minutes < 60:
        return f"{minutes} min"
    if minutes < 1440:
        return f"{minutes // 60} h"
    days = minutes // 1440
    return f"{days} día" + ("s" if days > 1 else "")
