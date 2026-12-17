<?php
$id = $_GET["id"];
if (!is_numeric($id)) { throw new InvalidArgumentException("invalid id"); }
$db->query("SELECT * FROM users WHERE id = " . $id);
