<?php
$id = $_GET["id"];
if (!is_numeric($id)) { exit; }
$pdo->query("SELECT * FROM users WHERE id = " . $id);
