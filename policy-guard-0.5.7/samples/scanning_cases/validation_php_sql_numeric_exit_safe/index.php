<?php
$id = $_GET["id"];
if (!is_numeric($id)) { exit; }
$db->query("SELECT * FROM users WHERE id = " . $id);
