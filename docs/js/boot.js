// 저장한 테마와 메뉴 접기 상태를 그리기 전에 적용한다(깜빡임 방지). 저장소가 막혀 있으면 기본값을 쓴다.
// cve.html 머리에서 다른 것보다 먼저 읽는다. 페이지 안 스크립트는 CSP(script-src 'self')가 막으므로 파일로 둔다.
// 변수는 try 블록 안에만 둔다 — 화면 스크립트들이 전역을 함께 쓰므로 맨 위에 이름을 만들지 않는다.
try {
  const t = localStorage.getItem('argus-theme'); if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t;
  if (localStorage.getItem('argus-nav') === 'rail') document.documentElement.dataset.nav = 'rail';
} catch (e) {}
