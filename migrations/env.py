from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from uesh_api import models  # noqa: F401  (registers tables)
from uesh_api.config import get_settings
from uesh_api.db import Base

config = context.config
if config.config_file_name and config.get_main_option("sqlalchemy.url") == "":
    fileConfig(config.config_file_name)
url = config.get_main_option("sqlalchemy.url") or get_settings().database_url
target_metadata = Base.metadata

# PostgreSQL-only objects created by hand in migrations (not expressible portably in the models).
MANUAL_OBJECTS = {"ix_chunks_fts"}


def include_object(obj, name, type_, reflected, compare_to):
    return not (type_ == "index" and name in MANUAL_OBJECTS)


def run_offline() -> None:
    context.configure(url=url, target_metadata=target_metadata, literal_binds=True, include_object=include_object,
                      render_as_batch=url.startswith("sqlite"))
    with context.begin_transaction():
        context.run_migrations()


def run_online() -> None:
    engine = engine_from_config({"sqlalchemy.url": url}, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata,
                          render_as_batch=url.startswith("sqlite"), compare_type=True,
                          include_object=include_object)
        with context.begin_transaction():
            context.run_migrations()


run_offline() if context.is_offline_mode() else run_online()
