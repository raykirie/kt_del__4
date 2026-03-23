CREATE TABLE IF NOT EXISTS public.users (
  id        SERIAL PRIMARY KEY,
  username  TEXT NOT NULL,
  password  TEXT NOT NULL,
  is_admin  INTEGER DEFAULT 0
);

INSERT INTO public.users (username, password, is_admin) VALUES
  ('admin',  'secret123', 1),
  ('user1',  'qwerty',    0),
  ('user2',  'pass456',   0);
