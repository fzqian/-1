-- 朋友圈宣发排期工具 - 云端数据库初始化脚本（脱敏版）
-- 适用：PostgreSQL / Supabase / WorkBuddy Cloud BaaS
-- 说明：本文件只包含表结构、函数、权限与 RLS，不包含任何业务数据。

-- 1. 管理员账号表
create table if not exists public.pyq_auth (
  username text primary key,
  pass_hash text not null
);

-- 2. 共享状态表：整份排期状态作为一个 JSONB 文档保存，id=1 为单一共享文档
create table if not exists public.pyq_schedule (
  id int primary key default 1,
  state jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

-- 3. 初始化一条空状态，不包含具体业务数据
insert into public.pyq_schedule (id, state)
values (1, '{"items":[],"pool":[],"log":[],"week":4}'::jsonb)
on conflict (id) do nothing;

-- 4. 管理员账号初始化（部署后自行执行；不要写死在代码包中）
-- insert into public.pyq_auth (username, pass_hash)
-- values ('ADMIN_USER', md5('CHANGE_ME'))
-- on conflict (username) do update set pass_hash = excluded.pass_hash;
--
-- 修改管理员密码：
-- update public.pyq_auth set pass_hash = md5('NEW_PASSWORD') where username = 'ADMIN_USER';

-- 5. 行级安全
alter table public.pyq_schedule enable row level security;
alter table public.pyq_auth enable row level security;

-- pyq_auth 不开放给前端直接访问，只通过服务端函数校验
revoke all on table public.pyq_auth from anon, authenticated;

-- pyq_schedule 允许访客读取，写入只能走 pyq_save
grant usage on schema public to anon, authenticated;
grant select on table public.pyq_schedule to anon, authenticated;
revoke insert, update, delete on table public.pyq_schedule from anon, authenticated;

drop policy if exists pyq_schedule_read_all on public.pyq_schedule;
create policy pyq_schedule_read_all
on public.pyq_schedule
for select
to anon, authenticated
using (true);

-- 6. 管理员登录函数：密码在服务端比对 md5
create or replace function public.pyq_login(u text, p text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  return exists (
    select 1
    from public.pyq_auth a
    where a.username = u
      and a.pass_hash = md5(p)
  );
end;
$$;

-- 7. 管理员保存函数：校验账号密码后写入共享状态
create or replace function public.pyq_save(u text, p text, s jsonb)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  if not exists (
    select 1
    from public.pyq_auth a
    where a.username = u
      and a.pass_hash = md5(p)
  ) then
    return false;
  end if;

  update public.pyq_schedule
  set state = s, updated_at = now()
  where id = 1;

  return true;
end;
$$;

-- 8. 允许前端调用两个服务端函数
grant execute on function public.pyq_login(text, text) to anon, authenticated;
grant execute on function public.pyq_save(text, text, jsonb) to anon, authenticated;
