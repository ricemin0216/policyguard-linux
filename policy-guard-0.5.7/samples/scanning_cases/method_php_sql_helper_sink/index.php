<?php
function run_query($db, $sql) {
    $db->query($sql);
}
$sql = "SELECT * FROM users WHERE id = " . $_GET["id"];
run_query($db, $sql);
