<?php
declare(strict_types=1);
echo 'extension_loaded(c2pa)=' . (extension_loaded('c2pa') ? 'yes' : 'no') . PHP_EOL;
echo 'extension_loaded(c2pa_php)=' . (extension_loaded('c2pa_php') ? 'yes' : 'no') . PHP_EOL;
foreach (get_loaded_extensions() as $ext) {
  if (stripos($ext, 'c2') !== false) {
    echo "loaded_ext=$ext\n";
  }
}
foreach (get_declared_classes() as $class) {
  if (str_starts_with($class, 'C2PA\\')) {
    echo "class=$class\n";
  }
}
