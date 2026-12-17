<?php
$message = $_GET["message"];
exec("printf %s " . escapeshellarg($message));
