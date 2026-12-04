-- «Любовь не по любви» — схема БД + Row Level Security
-- Роль admin выставляет ТОЛЬКО серверная функция tg-auth (service role)
-- по секрету ADMIN_TELEGRAM_ID. Клиент изменить роль не может.

create extension if not exists pgcrypto;

create table profiles (
  id uuid primary key default gen_random_uuid(),
  telegram_id bigint unique not null,
  username text,
  first_name text,
  photo_url text,
  role text not null default 'reader' check (role in ('reader','admin')),
  banned boolean not null default false,
  created_at timestamptz not null default now()
);

create or replace function is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from profiles
                 where id = auth.uid() and role = 'admin' and not banned)
$$;

create table fanfics (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text not null default '',
  cover_url text,
  genres text[] not null default '{}',
  author_name text not null default '',
  status text not null default 'draft' check (status in ('draft','published')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table chapters (
  id uuid primary key default gen_random_uuid(),
  fanfic_id uuid not null references fanfics(id) on delete cascade,
  number int not null,
  title text not null,
  content_html text not null default '',   -- санитизируется на клиенте (DOMPurify) и при записи
  status text not null default 'draft' check (status in ('draft','published')),
  published_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (fanfic_id, number)
);

create table reactions (
  chapter_id uuid not null references chapters(id) on delete cascade,
  user_id uuid not null references profiles(id) on delete cascade,
  value smallint not null check (value in (1, -1)),
  primary key (chapter_id, user_id)       -- один голос на серию; смена = upsert
);

create table comments (
  id uuid primary key default gen_random_uuid(),
  chapter_id uuid not null references chapters(id) on delete cascade,
  user_id uuid not null references profiles(id) on delete cascade,
  parent_id uuid references comments(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 2000),
  hidden boolean not null default false,   -- модерация
  created_at timestamptz not null default now()
);

create table favorites (
  user_id uuid not null references profiles(id) on delete cascade,
  fanfic_id uuid references fanfics(id) on delete cascade,
  chapter_id uuid references chapters(id) on delete cascade,
  created_at timestamptz not null default now(),
  check ((fanfic_id is null) <> (chapter_id is null))
);
create unique index on favorites (user_id, fanfic_id) where fanfic_id is not null;
create unique index on favorites (user_id, chapter_id) where chapter_id is not null;

create table reading_progress (
  user_id uuid not null references profiles(id) on delete cascade,
  chapter_id uuid not null references chapters(id) on delete cascade,
  fanfic_id uuid not null references fanfics(id) on delete cascade,
  scroll real not null default 0 check (scroll between 0 and 1),
  updated_at timestamptz not null default now(),
  primary key (user_id, chapter_id)
);

create table chapter_views (
  chapter_id uuid not null references chapters(id) on delete cascade,
  user_id uuid not null references profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (chapter_id, user_id)        -- уникальный просмотр на пользователя
);

-- Статистика серий (лайки/дизлайки/просмотры/комментарии)
create view chapter_stats with (security_invoker = false) as
select c.id as chapter_id,
  coalesce((select count(*) from reactions r where r.chapter_id = c.id and r.value = 1), 0)  as likes,
  coalesce((select count(*) from reactions r where r.chapter_id = c.id and r.value = -1), 0) as dislikes,
  coalesce((select count(*) from chapter_views v where v.chapter_id = c.id), 0) as views,
  coalesce((select count(*) from comments m where m.chapter_id = c.id and not m.hidden), 0) as comments
from chapters c where c.status = 'published' or is_admin();
grant select on chapter_stats to anon, authenticated;

create or replace function record_view(p_chapter uuid) returns void
language sql security definer set search_path = public as $$
  insert into chapter_views (chapter_id, user_id)
  select p_chapter, auth.uid()
  where auth.uid() is not null
    and exists (select 1 from chapters where id = p_chapter and status = 'published')
  on conflict do nothing
$$;

create or replace function touch_updated() returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end $$;
create trigger t_fanfics before update on fanfics for each row execute function touch_updated();
create trigger t_chapters before update on chapters for each row execute function touch_updated();

-- ============ RLS ============
alter table profiles enable row level security;
alter table fanfics enable row level security;
alter table chapters enable row level security;
alter table reactions enable row level security;
alter table comments enable row level security;
alter table favorites enable row level security;
alter table reading_progress enable row level security;
alter table chapter_views enable row level security;

-- profiles: читать можно публичные поля; писать с клиента нельзя вообще
revoke all on profiles from anon, authenticated;
grant select (id, username, first_name, photo_url, role) on profiles to anon, authenticated;
create policy profiles_read on profiles for select using (true);

-- fanfics / chapters: читатели видят только опубликованное, админ — всё и пишет
create policy fanfics_read on fanfics for select
  using (status = 'published' or is_admin());
create policy fanfics_admin on fanfics for all
  using (is_admin()) with check (is_admin());

create policy chapters_read on chapters for select using (
  is_admin() or (status = 'published' and exists
    (select 1 from fanfics f where f.id = fanfic_id and f.status = 'published')));
create policy chapters_admin on chapters for all
  using (is_admin()) with check (is_admin());

-- reactions: только свои, одна строка на серию
create policy reactions_read on reactions for select using (user_id = auth.uid());
create policy reactions_write on reactions for all
  using (user_id = auth.uid())
  with check (user_id = auth.uid() and exists
    (select 1 from profiles p where p.id = auth.uid() and not p.banned));

-- comments: видны не скрытые (+ свои, + админу всё)
create policy comments_read on comments for select
  using (not hidden or user_id = auth.uid() or is_admin());
create policy comments_insert on comments for insert
  with check (user_id = auth.uid() and not hidden and exists
    (select 1 from profiles p where p.id = auth.uid() and not p.banned)
    and exists (select 1 from chapters c where c.id = chapter_id and c.status = 'published'));
create policy comments_delete on comments for delete
  using (user_id = auth.uid() or is_admin());
create policy comments_moderate on comments for update
  using (is_admin()) with check (is_admin());

-- личные данные: только владелец
create policy favorites_own on favorites for all
  using (user_id = auth.uid()) with check (user_id = auth.uid());
create policy progress_own on reading_progress for all
  using (user_id = auth.uid()) with check (user_id = auth.uid());
-- chapter_views: прямого доступа нет, только через record_view()

-- Storage: публичное чтение обложек, запись только админу
insert into storage.buckets (id, name, public) values ('covers', 'covers', true)
  on conflict do nothing;
create policy covers_read on storage.objects for select using (bucket_id = 'covers');
create policy covers_admin_write on storage.objects for all
  using (bucket_id = 'covers' and is_admin())
  with check (bucket_id = 'covers' and is_admin());
