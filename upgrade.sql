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
