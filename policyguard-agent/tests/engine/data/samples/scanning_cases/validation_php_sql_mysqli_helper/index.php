<?php
function run_query($db, $sql) {
    mysqli_query($db, $sql);
}
$sql = "SELECT * FROM users WHERE id = " . $_COOKIE["id"];
run_query($db, $sql);
