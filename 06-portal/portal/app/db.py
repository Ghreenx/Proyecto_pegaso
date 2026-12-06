"""Acceso a PostgreSQL con la cuenta pegaso_portal: lee solo las vistas del esquema portal y solo añade
decisiones (los permisos los impone la base; ver n8n/db/013_portal_v1.sql)."""
import psycopg
from psycopg.rows import dict_row

OPTIONS = "-c statement_timeout=20000 -c lock_timeout=5000"


class Database:
    def __init__(self, dsn):
        self.dsn = dsn

    def _connect(self):
        return psycopg.connect(self.dsn, row_factory=dict_row, application_name="pegaso-portal", options=OPTIONS, connect_timeout=10)

    def all(self, sql, params=()):
        with self._connect() as con:
            return con.execute(sql, params).fetchall()

    def one(self, sql, params=()):
        with self._connect() as con:
            return con.execute(sql, params).fetchone()

    def insert(self, sql, params=()):
        """INSERT sin RETURNING (la cuenta del portal no puede leer las tablas, solo añadir)."""
        with self._connect() as con:
            con.execute(sql, params)
            con.commit()
