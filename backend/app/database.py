"""Database URL handling for SQLite, Neon and Supabase PostgreSQL."""
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sqlalchemy.pool import NullPool


def normalize_url(url: str) -> str:
    """Accept provider connection strings as copied (postgres:// or postgresql://) and select psycopg 3."""
    for prefix in ('postgres://', 'postgresql://'):
        if url.startswith(prefix):
            url = 'postgresql+psycopg://' + url[len(prefix):]
            break
    parts = urlsplit(url)
    host = (parts.hostname or '').lower()
    if host.endswith(('.supabase.co', '.supabase.com')):
        query = dict(parse_qsl(parts.query))
        query.setdefault('sslmode', 'require')  # Supabase requires TLS; don't rely on the copied string including it.
        url = urlunsplit(parts._replace(query=urlencode(query)))
    return url


def engine_options(url: str) -> dict:
    if url.startswith('sqlite'):
        return {'connect_args': {'check_same_thread': False, 'timeout': 20}, 'pool_pre_ping': True}
    parts = urlsplit(url)
    if parts.port == 6543:
        # Supabase/PgBouncer transaction pooling: connections are shared between clients,
        # so let the pooler own pooling and turn off psycopg's server-side prepared statements.
        return {'poolclass': NullPool, 'connect_args': {'prepare_threshold': None}}
    # Direct or session-mode connections (Supabase session pooler on port 5432, Neon):
    # keep a small pool well inside free-plan connection limits and recycle idle sockets.
    return {'pool_pre_ping': True, 'pool_size': 5, 'max_overflow': 5, 'pool_recycle': 300}
