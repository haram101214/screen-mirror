const f = document.getElementById("regform");
if (f) f.addEventListener("submit", e => {
  if (document.getElementById("pw").value !== document.getElementById("pw2").value) {
    e.preventDefault(); alert("비밀번호가 서로 다릅니다.");
  }
});
