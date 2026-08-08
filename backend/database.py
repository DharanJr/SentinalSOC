from supabase import create_client, Client
from backend.config import settings

supabase_client: Client | None = None


def get_database() -> Client:
    """Return initialized Supabase client instance."""
    global supabase_client
    if supabase_client is None:
        supabase_client = create_client(settings.SUPABASE_URL, settings.SUPABASE_KEY)
    return supabase_client


async def init_db():
    """Confirm Supabase connection setup on application startup."""
    client = get_database()
    return client


async def close_db():
    """Clear database client instance on application shutdown."""
    global supabase_client
    supabase_client = None
