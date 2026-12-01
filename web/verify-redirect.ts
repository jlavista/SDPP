const hash = window.location.hash.toLowerCase();
const target = hash === '#implementers'
  ? './developers.html#implementers'
  : hash === '#demo'
    ? './verify-file.html#demo'
    : hash === '#guide'
      ? './verify-file.html#guide'
      : './verify-file.html#files';

window.location.replace(target);
