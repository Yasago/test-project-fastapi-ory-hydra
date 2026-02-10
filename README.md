# Test project FastApi+Ory+Hydra

## Создание клиента

1) docker compose exec -T hydra hydra create client \
   --endpoint http://127.0.0.1:4445 \
   --format json \
   --grant-type authorization_code,refresh_token \
   --response-type code \
   --scope openid --scope offline --scope read:public --scope read:admin \
   --redirect-uri http://127.0.0.1:5555/callback

## Получение токена через hydra perform authorization-code

1) docker compose exec hydra hydra perform authorization-code \
   --client-id <client_id> \
   --client-secret <client_secret> \
   --endpoint http://127.0.0.1:4444/ \
   --port 5555 \
   --scope openid --scope offline --scope read:public --scope read:admin \
   --skip \
   --no-open \
   --no-shutdown


2) http://127.0.0.1:5555/login?login_challenge=<challenge>

3) docker compose exec hydra hydra introspect token \
   --endpoint http://127.0.0.1:4445/ \
   --format json-pretty \
   <TOKEN>

## Curl к /public и /admin

## Запуск тестов pytest
