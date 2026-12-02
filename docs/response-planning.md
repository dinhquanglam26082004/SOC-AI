# Kế hoạch phản ứng do AI đề xuất

## Luồng

```text
Cảnh báo + báo cáo điều tra đã lưu
  → tra cứu nguồn tham khảo trong kho tri thức
  → AI tự diễn đạt đề xuất, đối tượng, lý do và mã trích dẫn
  → AI tự đối chiếu bản nháp với định nghĩa nguồn và báo cáo
  → kiểm tra mã nguồn và mã bằng chứng có tồn tại
  → chuyên viên đối chiếu nội dung, duyệt hoặc từ chối
  → ghi nhận mô phỏng và lịch sử
```

Khi `RESPONSE_GUIDANCE_MODE=d3fend`, nguồn tham khảo cho bước phản ứng là
MITRE D3FEND; playbook không được tra trong bước này. Tra cứu playbook phục vụ
điều tra là một chức năng riêng. Chế độ `playbook` có thể bật lại nếu cần.

Với mọi loại cảnh báo, hệ thống lấy mã và tên kỹ thuật ATT&CK nếu rule hoặc
báo cáo có cung cấp, tìm đồng thời theo ngữ nghĩa và theo các quan hệ suy diễn
ATT&CK–D3FEND trong dữ liệu MITRE đã lập chỉ mục. Không có bảng ánh xạ viết
riêng cho từng kiểu tấn công. Mã của rule và quan hệ suy diễn chỉ là gợi ý tìm
kiếm: chúng không chứng minh kỹ thuật đã xảy ra hoặc biện pháp phù hợp. Nếu
không có mã ATT&CK, hệ thống chỉ dùng truy vấn ngữ nghĩa từ nội dung sự kiện.

Mỗi kế hoạch nhận tối đa 25 tài liệu D3FEND khác nhau; có thể đặt giới hạn thấp
hơn bằng `RESPONSE_D3FEND_MAX_REFERENCES`. Hệ thống kết hợp thứ hạng tìm kiếm
vector, từ khóa BM25 và quan hệ ATT&CK suy diễn, sau đó bỏ trùng và chọn những
nguồn có thứ hạng cao nhất. Đây là phép ước lượng, có thể bỏ sót nguồn phù hợp
hoặc đưa vào nguồn chưa phù hợp; điểm xếp hạng không phải xác suất hay bằng chứng.
Kho tri thức không bị giới hạn ở 25 tài liệu. Bản đầy đủ của các nguồn được chọn
được lưu trong kế hoạch; model nhận định nghĩa gốc theo nhiều nhóm vừa với cửa sổ
ngữ cảnh. Nếu một định nghĩa quá dài, nội dung được tách tiếp. Bản tiếng Anh và
tiếng Việt vẫn được lưu để đối chiếu.

Chỉ mục vector D3FEND dùng tên và định nghĩa rút gọn để tránh embedding bỏ qua
những phần quan trọng khi tài liệu dài. Sau khi thay đổi cách lập chỉ mục, chạy
`python -m rag.ingest --only d3fend` khi ứng dụng đang dừng để cập nhật riêng
kho D3FEND; không xóa hoặc lập lại các loại tài liệu khác.

Ở chế độ D3FEND, bước phản ứng dùng kết luận và những điểm chưa rõ trong báo cáo
điều tra đã lưu. Không gọi lại công cụ điều tra, không đọc lại log hay gửi nội dung
bằng chứng gốc cho model. Hệ thống chỉ đọc mã và loại bằng chứng để kiểm tra những
mã mà báo cáo đã trích dẫn; bằng chứng đầy đủ vẫn ở hồ sơ để chuyên viên đối chiếu.
Nếu báo cáo dài, phần đưa vào model được rút gọn và có thông báo trên kế hoạch.
Model không xác minh lại tính đúng đắn của kết luận điều tra khi lập kế hoạch.

## Cách tạo đề xuất

Ở chế độ D3FEND, AI nhận cảnh báo tóm tắt, báo cáo điều tra và định nghĩa của các
nguồn liên quan. AI tự viết tên hành động, đối tượng và lý do, kèm mã tài liệu
và, nếu phù hợp, mã bằng chứng có trong báo cáo. Code
không đưa danh mục hành động có mô tả mẫu cho AI, không tự gán mức ảnh hưởng,
mã giảm thiểu, lệnh mô phỏng hay lệnh hoàn tác. Thứ tự đề xuất do AI trả về.

Code kiểm tra mã trích dẫn có thuộc dữ liệu của lượt điều tra và nguồn đã cấp
hay không. Với nguồn D3FEND, model thực hiện thêm một lượt tự đối chiếu từng
nguồn với từng đề xuất. Đề xuất chưa có nguồn được model xác nhận chuyển vào mục
chuyên viên xác minh và không tự đưa vào gợi ý Telegram; chuyên viên vẫn có thể
đối chiếu và duyệt mô phỏng. Đây là tự đánh giá của cùng model,
không chứng minh đoạn MITRE phù hợp với hành động hoặc sự cố. Nếu lượt này lỗi,
không hiển thị bản nháp như đề xuất có nguồn. Chuyên viên cần đối chiếu nguồn
gốc và bằng chứng trước khi duyệt. Nếu không có tài liệu D3FEND hợp lệ, hệ thống không tự
thay thế bằng playbook. Bản dịch tiếng Việt của định nghĩa được đánh dấu là dịch
tự động; nội dung gốc vẫn được lưu để đối chiếu.

Tên tiếng Việt được kết hợp từ bản dịch người dùng cung cấp và tệp bổ sung
`rag/documents/d3fend/vi/titles_supplement_vi.json`. Tệp bổ sung giữ tên tiếng Anh
để kiểm tra tương ứng với ontology trước khi lập chỉ mục; mỗi tài liệu được lập
chỉ mục vẫn chứa cả tên và định nghĩa gốc tiếng Anh. Có thể tìm theo cả hai ngôn ngữ.
Với kế hoạch cũ, API chỉ bổ sung bản dịch cho phần hiển thị, không sửa nội dung hay
mã kiểm tra của nguồn đã lưu. Định nghĩa mới chỉ được dùng để hiển thị khi khớp
với mã băm của định nghĩa tiếng Anh trong bản chụp cũ.

Kế hoạch mới lưu `schema_version: 2`; kế hoạch và lịch sử cũ vẫn giữ nguyên dữ
liệu. Lập lại kế hoạch để có đề xuất theo cách mới. Với kế hoạch cũ, cơ chế bảo
vệ mục tiêu chặn IP cũ vẫn được áp dụng khi duyệt hoặc mô phỏng.

## Duyệt và mô phỏng

Chuyên viên chọn từng đề xuất để duyệt hoặc từ chối. Mục mô phỏng chỉ ghi nhận
đề xuất đã duyệt trong lịch sử; không thực hiện lệnh hoặc thay đổi máy. Các kế
hoạch cũ có thể chứa lệnh mẫu đã lưu, nhưng giao diện mới không đưa chúng thành
hướng dẫn phản ứng. Chưa có adapter thực thi thật: `RESPONSE_EXECUTION_MODE`
khác `simulate` trả HTTP 501.

Verdict benign hiện vẫn không tạo kế hoạch qua API; với điều tra adaptive v2
có verdict inconclusive, gợi ý tự động mặc định được hoãn để chuyên viên chủ
động yêu cầu. Các điều kiện này thuộc luồng điều tra hiện tại.

## API

| Endpoint | Mục đích |
| --- | --- |
| `POST /api/alerts/{id}/response/plan` | Tạo kế hoạch cho cuộc điều tra đã hoàn tất. |
| `GET /api/alerts/{id}/response/plan` | Xem kế hoạch mới nhất của lượt điều tra. |
| `POST /api/response/plans/{plan_id}/decision` | Lưu các đề xuất được duyệt hoặc từ chối. |
| `POST /api/response/execute` | Ghi nhận mô phỏng đề xuất đã duyệt. |
| `GET /api/response/history` | Xem lịch sử ghi nhận mô phỏng. |

## Cấu hình

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `RESPONSE_GUIDANCE_MODE` | `playbook` | Nguồn tham khảo phản ứng; dùng `d3fend` để tạm dừng playbook. |
| `RESPONSE_D3FEND_MAX_REFERENCES` | `25` | Số nguồn D3FEND tối đa trong mỗi kế hoạch; đặt từ 1 đến 25. |
| `OLLAMA_NUM_CTX` | `4096` | Cửa sổ ngữ cảnh của mỗi lượt gọi model. |
| `OLLAMA_NUM_PREDICT` | `1024` | Số token đầu ra tối đa của mỗi lượt gọi model. |
| `RESPONSE_CONTEXT_CHARS` | `3500` | Giới hạn tóm tắt bằng chứng trong chế độ playbook cũ; không áp dụng cho chế độ D3FEND. |
| `RESPONSE_EXECUTION_MODE` | `simulate` | Chỉ ghi nhận mô phỏng. |
| `RESPONSE_PROTECTED_TARGETS` | rỗng | Bảo vệ mục tiêu IP của kế hoạch theo định dạng cũ. |

Giới hạn tài liệu phụ thuộc cửa sổ ngữ cảnh của model và không bảo đảm tìm được
mọi biện pháp MITRE liên quan. Bằng chứng quan sát có thể thiếu hoặc bị cắt;
tài liệu hướng dẫn không chứng minh sự cố đã xảy ra.
