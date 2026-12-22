<?php
// Same-origin Laravel entry point; only the compiled frontend and API are public.
define('LARAVEL_START', microtime(true));
require __DIR__.'/backend/vendor/autoload.php';
$app=require __DIR__.'/backend/bootstrap/app.php';
$app->handleRequest(Illuminate\Http\Request::capture());
