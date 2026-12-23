# selfauthwm-lab

Census exact cho câu hỏi: watermark diffusion nhúng payload bằng cách
giữ/hoán đổi (retain/swap) các cặp giá trị latent, rồi tự xác thực bằng
chính payload giải mã được — cơ chế đó mạnh và mong manh ở đâu khi đảo
ngược latent có nhiễu và ảnh bị sửa (tamper)?

Điểm xuất phát là abstract của Xiaoxi Kong, Jiajie Wu, Qi Chang và
Bin Li, *Self-Authenticating Diffusion Watermarking for Provenance
Verification and Tamper Localization* (arXiv:2612.37383, nộp
22/12/2026, accepted AAAI 2027 theo ghi chú của tác giả): watermark
bền vững cho bằng chứng nguồn gốc nhưng tạo mơ hồ quy thuộc — ảnh bị
sửa độc hại vẫn có thể gắn với nguồn gốc. Payload được nhúng bằng cách
giữ hoặc hoán đổi các cặp giá trị latent ban đầu, bảo toàn multiset và
phân phối biên thực nghiệm. Khi giải mã, các cặp latent đảo ngược được
gộp theo signal margin để khôi phục payload tạm; payload đó dựng lại
tham chiếu latent đã xác thực, lệch dấu so với tham chiếu cho bằng
chứng tamper không cần huấn luyện, và bản đồ tamper ức chế các cặp
hỏng trong vòng giải mã thứ hai. Tác giả báo cải thiện khôi phục
watermark, giữ chất lượng sinh ảnh và định vị tamper chính xác
(khẳng định của tác giả).

Lab này **chỉ đọc abstract**, không tái lập phương pháp hay thực
nghiệm của tác giả. Thay vào đó lab tự định nghĩa mô hình rời rạc
tường minh, tính exact bằng `Fraction`, thư viện chuẩn thuần:

- Giá trị latent thuộc `{-3,-2,-1,1,2,3}`; một bit payload nằm trên
  `r` cặp, nhúng bằng cách sắp thứ tự cặp giảm dần (bit 1) hoặc tăng
  dần (bit 0) — chỉ hoán đổi, không đổi giá trị. Margin của cặp là
  `d = |a-b|`.
- Đảo ngược cộng nhiễu rời rạc mỗi tọa độ
  (`-2..2` với xác suất `1/8,1/4,1/4,1/4,1/8`); phiếu của cặp là dấu
  hiệu quan sát, hòa tính nửa phiếu sai.
- Tamper hai kiểu: hoán đổi lại cặp (swap — đảo dấu thật) hoặc thay
  bằng cặp ngẫu nhiên mới (repl). Cờ tamper là lệch dấu so với tham
  chiếu dựng từ payload tạm; vòng hai ức chế các cặp bị cờ.

## Phát hiện chính (benchmark 8 bảng, chạy ~4 giây)

- **Margin quyết định tất cả, và cặp yếu chiếm đa số.** Xác suất lật
  phiếu theo margin: `d=1`: 29,69%, `d=2`: 14,06%, `d=3`: 4,69%,
  `d=4`: 0,78%, `d>=5`: 0 trong mô hình nhiễu này. Nhưng cặp ngẫu
  nhiên phân biệt có margin 1–2 chiếm 46,67%, và 1/6 cặp trùng giá trị
  không mã hóa được bit nào (hoán đổi không đổi thứ tự). Phiếu đúng
  trung bình 88,49%; majority `r=1/3/5/7` cho lỗi bit
  11,51/3,67/1,27/0,46%.
- **Swap rẻ và sạch hơn ép dấu.** Dịch chuyển bình phương trung bình
  mỗi tọa độ: swap 5,60 so với ép dấu (force sign pattern) 9,33; swap
  giữ nguyên multiset/marginal đúng tuyệt đối, ép dấu đổi số lượng giá
  trị dương trung bình 0,40 mỗi cặp — dấu vết thống kê mà swap không
  để lại.
- **Trọng số margin không bao giờ thua majority, nhưng không tối ưu.**
  Census mọi bộ margin `r=3` (216) và `r=5` (7.776): trọng số bằng
  margin thua majority 0 trường hợp, thắng 99/216 và 5.865/7.776 —
  nhưng thua trọng số log-odds tối ưu ở 72/216 và 3.355/7.776 trường
  hợp (ví dụ margins `(1,2,3)`: majority 5,83%, margin 5,26%,
  log-odds 4,69%). Gộp theo margin là heuristic đúng hướng, bão hòa
  log-odds mới là tối ưu.
- **Vòng hai ức chế theo cờ dấu là điểm cố định — trong mô hình phiếu
  dấu.** Nếu cờ = lệch dấu so với payload tạm và vòng hai chỉ loại các
  cặp bị cờ rồi gộp lại cùng cách, kết quả **không thể đổi**: mọi cặp
  còn lại đều đồng dấu với payload tạm. Kiểm chứng exact: lỗi vòng
  hai bằng lỗi vòng một ở mọi cấu hình swap/repl đã census. Lợi ích
  vòng hai trong hệ thật, nếu có, phải đến từ ngoài phiếu dấu: độ lớn
  margin quan sát, cấu trúc chéo bit, hoặc tham chiếu giàu hơn dấu.
- **Cờ theo độ lớn margin quan sát phá được điểm cố định, nhưng hai
  mặt.** Ức chế cặp có `|hiệu quan sát| <= 1` (phiếu không đáng tin):
  tamper nhẹ `d=2,r=5,t=1` lỗi 7,23% -> 5,43%; nhưng tamper nặng
  `d=3,r=5,t=2` lỗi 12,01% -> 13,75% — khi cặp hỏng gần nửa, ức chế
  cắt cả phiếu sạch yếu và khóa sai lầm. Trọng số theo margin quan
  sát còn tệ hơn dưới swap-tamper (`d=3,r=5,t=2`: 22,29%) vì cặp bị
  hoán đổi với margin quan sát lớn được trọng số khổng lồ.
- **Bản đồ tamper: recall cao, precision thấp khi tamper ít.** Với
  payload đúng, recall 88,49% nhưng false-flag 11,51%; ở tỉ lệ tamper
  5% precision chỉ 28,81%, 10% -> 46,07%, 25% -> 71,93%. Ngưỡng margin
  đổi recall lấy precision: chỉ cờ cặp margin >= 3 cho precision
  88,20% ở f=10% nhưng recall còn 52,55%; margin >= 5 precision 100%
  (false-flag 0) nhưng recall 20,00%. Bằng chứng nguồn gốc bền vững
  và bằng chứng toàn vẹn là hai đại lượng khác nhau — đúng mơ hồ quy
  thuộc abstract nêu.
- **Cách ghép cặp latent là quyết định thiết kế thật.** Census 462
  multiset 6 giá trị, mục tiêu tối thiểu tổng xác suất lật: ghép kề
  nhau sau khi sắp xếp tối ưu chỉ 56/462, ghép cực trị (nhỏ nhất với
  lớn nhất) tối ưu 231/462 nhưng vẫn còn gap trung bình 0,0879; ghép
  kề nhau gap 0,6345 — gần như lãng phí toàn bộ ngân sách margin.
- **Giả mạo mạch lạc không bị cờ; parity chéo bit cứu một phần.**
  Hoán đổi toàn bộ `r` cặp của một bit: payload lật, tham chiếu lật
  theo, tỉ lệ cờ bằng đúng tỉ lệ false-flag của ảnh sạch — tự xác
  thực chỉ bắt tamper không mạch lạc. Thêm 1 bit parity cho 2 bit dữ
  liệu (ML trên 4 codeword): sạch `d=2,r=5` lỗi 2,23% -> 0,76%; một
  bit bị swap toàn bộ lỗi 97,77% -> 66,66% — parity biến giả mạo chắc
  chắn thành tung đồng xu lệch, không hơn, vì codeword giả vẫn hợp lệ
  một nửa thời gian.

## Chạy

```bash
python3 -m unittest discover -s tests   # 24 test
python3 -m benchmarks.bench             # 8 bảng exact
```

## Giới hạn

Latent rời rạc 6 giá trị, nhiễu đảo ngược rời rạc và độc lập, một bit
mỗi nhóm cặp, không có không gian ảnh, không tương quan giữa các cặp,
không khóa bí mật cho cách ghép cặp. Kết quả điểm cố định của vòng
hai là định lý trong mô hình phiếu dấu này, không phải khẳng định về
hệ của tác giả — tham chiếu thật có thể dùng độ lớn và cấu trúc không
gian. Hướng v0.2: đọc toàn văn đối chiếu cách gộp margin/tham chiếu
thật, khóa ghép cặp bí mật và tấn công biết khóa một phần, mã sửa lỗi
chéo bit mạnh hơn parity, tamper không gian tương quan theo vùng,
margin liên tục với nhiễu Gaussian lượng tử hóa hữu tỉ.

## English summary

Exact rational toy census of self-authenticating diffusion
watermarking, prompted by the abstract of Kong et al.
(arXiv:2612.37383; abstract only, no reproduction). Payload bits are
embedded by ordering latent pairs (retain/swap), decoded by
margin-weighted sign votes under discrete inversion noise, and
authenticated against a reference rebuilt from the provisional
payload. Margin weighting never loses to majority vote across all
margin tuples for r=3 and r=5, but loses to optimal log-odds weights
in about a third of cases. Suppressing sign-mismatch-flagged pairs
and re-decoding is an exact fixed point under sign voting — the
second pass cannot change the bit — while magnitude-based
suppression helps under light tampering and hurts under heavy
tampering. Tamper-map precision is only 28.81% at a 5% tamper rate
despite 88.49% recall; margin thresholds trade recall for precision.
Coherent forgery (swapping every pair of a bit) is flag-invisible;
one parity bit per two data bits cuts its success from 97.77% to
66.66%. MIT licensed; standard library only.
