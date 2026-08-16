import asyncio
import asyncpg

async def main():
    conn = await asyncpg.connect('postgresql://campusbites_user:campusbites_password@localhost:5432/campusbites')

    # 6. Verify that all expected tables exist
    tables = await conn.fetch("""
        SELECT table_name 
        FROM information_schema.tables 
        WHERE table_schema = 'public'
    """)
    table_names = [t['table_name'] for t in tables]
    print("Tables found:", table_names)

    # 7. Verify specific features
    
    # 7.1 Foreign Keys, 7.5 Check constraints, 7.6 Unique Constraints
    constraints = await conn.fetch("""
        SELECT conname, contype, 
               (SELECT relname FROM pg_class WHERE oid = conrelid) AS table_name
        FROM pg_constraint
        WHERE conrelid IN (SELECT oid FROM pg_class WHERE relnamespace = 'public'::regnamespace)
    """)
    print("\nConstraints:")
    for c in constraints:
        print(f"  {c['table_name']}: {c['conname']} ({c['contype']})")

    # 7.2 Indexes
    indexes = await conn.fetch("""
        SELECT indexname, tablename 
        FROM pg_indexes 
        WHERE schemaname = 'public'
    """)
    print("\nIndexes:")
    for idx in indexes:
        print(f"  {idx['tablename']}: {idx['indexname']}")

    # 7.4 PostgreSQL Enums
    enums = await conn.fetch("""
        SELECT t.typname, e.enumlabel
        FROM pg_type t 
        JOIN pg_enum e ON t.oid = e.enumtypid  
        JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace
        WHERE n.nspname = 'public'
    """)
    print("\nEnums:")
    for e in enums:
        print(f"  {e['typname']}: {e['enumlabel']}")

    # Columns metadata to check for UUID, timestamps, and integers
    columns = await conn.fetch("""
        SELECT table_name, column_name, data_type, column_default
        FROM information_schema.columns
        WHERE table_schema = 'public'
    """)
    print("\nColumns (UUID, timestamp with time zone, integer):")
    for col in columns:
        dt = col['data_type']
        if dt in ('uuid', 'timestamp with time zone', 'integer'):
            print(f"  {col['table_name']}.{col['column_name']} ({dt})")

    await conn.close()

if __name__ == '__main__':
    asyncio.run(main())
