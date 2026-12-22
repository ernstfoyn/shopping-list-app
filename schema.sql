create extension if not exists pgcrypto;
-- Handleliste — Supabase schema
-- Run in: Supabase dashboard → SQL Editor → New query → paste → Run

-- Lists (one per household/group)
create table if not exists public.lists (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  share_token text unique not null default encode(gen_random_bytes(12), 'hex'),
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

-- Membership (who can access a list)
create table if not exists public.list_members (
  list_id uuid not null references public.lists(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'member',
  created_at timestamptz not null default now(),
  primary key (list_id, user_id)
);

-- Items
create table if not exists public.items (
  id uuid primary key default gen_random_uuid(),
  list_id uuid not null references public.lists(id) on delete cascade,
  name text not null,
  qty text,
  category text not null default 'Annet',
  done boolean not null default false,
  added_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

-- Helpful indexes
create index if not exists items_list_id_idx on public.items(list_id);
create index if not exists list_members_user_id_idx on public.list_members(user_id);
create index if not exists lists_share_token_idx on public.lists(share_token);

-- RLS
alter table public.lists enable row level security;
alter table public.list_members enable row level security;
alter table public.items enable row level security;

-- Lists: members can read; owner can insert; anyone with valid share_token can join (via RPC below)
create policy "Members can read lists" on public.lists
  for select using (
    exists (select 1 from public.list_members m where m.list_id = id and m.user_id = auth.uid())
  );

create policy "Owners can insert lists" on public.lists
  for insert with check (auth.uid() = created_by);

create policy "Owners can update lists" on public.lists
  for update using (auth.uid() = created_by);

-- Members: users can read/insert their own memberships; owner can read all
create policy "Members can read memberships" on public.list_members
  for select using (
    auth.uid() = user_id
    or exists (select 1 from public.lists l where l.id = list_id and l.created_by = auth.uid())
  );

create policy "Users can join lists via RPC" on public.list_members
  for insert with check (auth.uid() = user_id);

-- Items: members of the list can read/insert/update/delete
create policy "Members can read items" on public.items
  for select using (
    exists (select 1 from public.list_members m where m.list_id = items.list_id and m.user_id = auth.uid())
  );

create policy "Members can insert items" on public.items
  for insert with check (
    exists (select 1 from public.list_members m where m.list_id = items.list_id and m.user_id = auth.uid())
    and (added_by is null or added_by = auth.uid())
  );

create policy "Members can update items" on public.items
  for update using (
    exists (select 1 from public.list_members m where m.list_id = items.list_id and m.user_id = auth.uid())
  );

create policy "Members can delete items" on public.items
  for delete using (
    exists (select 1 from public.list_members m where m.list_id = items.list_id and m.user_id = auth.uid())
  );

-- RPC: join a list via share token (anyone authenticated with a valid token)
create or replace function public.join_list(p_token text)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_list_id uuid;
begin
  select id into v_list_id from public.lists where share_token = p_token;
  if v_list_id is null then
    raise exception 'Invalid share token';
  end if;
  insert into public.list_members (list_id, user_id)
  values (v_list_id, auth.uid())
  on conflict (list_id, user_id) do nothing;
  return v_list_id;
end;
$$;

-- Grant execute on the RPC to authenticated users
grant execute on function public.join_list(text) to authenticated;
begin;
alter table public.items add column if not exists archived boolean not null default false;

-- Avoid circular lookups between lists and list_members.
alter policy "Members can read memberships" on public.list_members
  using (user_id = auth.uid());
alter policy "Members can read lists" on public.lists
  using (created_by = auth.uid() or exists (
    select 1 from public.list_members m where m.list_id = lists.id and m.user_id = auth.uid()
  ));
-- Other users must use join_list with the invitation token.
alter policy "Users can join lists via RPC" on public.list_members
  with check (user_id = auth.uid() and role = 'owner' and exists (
    select 1 from public.lists l where l.id = list_members.list_id and l.created_by = auth.uid()
  ));
insert into public.list_members(list_id,user_id,role)
  select id,created_by,'owner' from public.lists where created_by is not null
  on conflict do nothing;
commit;
