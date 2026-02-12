# Test project FastApi+Ory+Hydra

## Создание клиента

1) docker compose exec hydra hydra create oauth2-client \
   --endpoint http://127.0.0.1:4445 \
   --id fastapi-client \
   --secret fastapi-secret \
   --grant-type authorization_code,refresh_token \
   --response-type code \
   --scope openid,offline,read:public,read:admin \
   --redirect-uri http://127.0.0.1:5555/callback \
   --format json-pretty

## Получение токена через hydra perform authorization-code

1) docker compose exec hydra hydra perform authorization-code \
   --client-id fastapi-client \
   --client-secret fastapi-secret \
   --endpoint http://127.0.0.1:4444/ \
   --port 5555 \
   --scope openid --scope offline --scope read:public --scope read:admin \
   --no-open \
   --no-shutdown


2) http://127.0.0.1:5555/login?login_challenge=<challenge>

3) docker compose exec hydra hydra introspect token \
   --endpoint http://127.0.0.1:4445/ \
   --format json-pretty \
   <TOKEN>

## Curl к /public и /admin

curl -i http://127.0.0.1:8000/admin -H "<Token>"

curl -i http://127.0.0.1:8000/public -H "<Token>

Пример вывода:

HTTP/1.1 200 OK
date: Thu, 12 Feb 2026 10:18:30 GMT
server: uvicorn
content-length: 139
content-type: application/json

{"ok":true,"endpoint":"admin","sub":"user","scopes":["openid","offline","read:public","read:admin"], 
"roles":["admin"],"tenant":"curl -i http://127.0.0.1:8000/public -H "Authorization: Bearer <Token>"
HTTP/1.1 200 OK

## Запуск тестов pytest
