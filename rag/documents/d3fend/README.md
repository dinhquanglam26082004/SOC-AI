# MITRE D3FEND trong kho tri thức

Các tệp được giữ nguyên nội dung nguồn MITRE phiên bản 1.6.0; hai tệp lớn được
nén gzip để thuận tiện lưu trữ:

| Tệp | Nguồn chính thức | SHA-256 của nội dung chưa nén |
| --- | --- | --- |
| `d3fend-1.6.0.csv` | https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.csv | Danh mục kỹ thuật |
| `d3fend-1.6.0.json.gz` | https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.json | `e1546d432c6aa64d45b62dd9e9484b0774ae84de7ff3605ff9dd4e20278957bf` |
| `d3fend-full-mappings-1.6.0.csv.gz` | https://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend-full-mappings.csv | `2b86a5a19de143560b75fb2b443a7ac60335d60dfb6b08a7a6e9a53a052ad79f` |

Mỗi kỹ thuật trong bảng chính được lập chỉ mục thành một tài liệu `d3fend` có
mã, tên, nhóm và định nghĩa từ ontology. Khi MITRE có bài viết, tài liệu bao
gồm phần mô tả, cách hoạt động và lưu ý trong ontology. Nguồn cũng có các tài
liệu tham khảo và quan hệ suy diễn với ATT&CK Enterprise, ATT&CK ICS hoặc
SPARTA qua hiện vật số. Mỗi cặp được giữ với tối đa hai đường liên hệ mẫu;
tệp mapping gốc vẫn giữ tất cả các dòng.

## Nhãn tiếng Việt do người dùng cung cấp

Thư mục `vi/` chứa các nhãn và ghi chú phạm vi được trích từ tệp ZIP do người
dùng cung cấp, cùng `labels_vi.json` được tạo từ chỉ mục trong ZIP. Bản dịch
không phải nội dung gốc được xác nhận bởi MITRE. ZIP có 185 nhãn trong tổng
5.323 thực thể; 112 trong 271 kỹ thuật thuộc danh mục 1.6.0 hiện tại được ghép
theo URI và đối chiếu tên tiếng Anh. Giao diện ưu tiên tên tiếng Việt kèm tên
gốc, các kỹ thuật còn lại giữ tên gốc. Định dạng gốc và giấy phép được giữ tại
`vi/`; dấu SHA-256 tệp ZIP nằm trong `labels_vi.json` để đối chiếu.

ZIP không có định nghĩa tiếng Việt. Để bổ sung, `vi/definitions_vi.json` chứa
bản dịch tự động từ Google Translate cho 271 định nghĩa công khai của MITRE,
đã điều chỉnh một số thuật ngữ; chưa được thẩm định toàn bộ. Tệp ghi SHA-256
của từng định nghĩa gốc; trình nhập từ chối nếu nội dung nguồn thay đổi. Tài
liệu hiển thị cả định nghĩa dịch và tiếng Anh gốc; phần bài viết chi tiết và
quan hệ vẫn bằng tiếng Anh. Không coi bản dịch là tài liệu chính thức của MITRE.

Các quan hệ là kết quả suy diễn của MITRE, không chứng minh biện pháp có hiệu
quả hoặc phù hợp với sự cố. Tri thức không phải bằng chứng sự cố. ChromaDB lưu
các tài liệu dạng vector và không hoạt động như một cơ sở dữ liệu đồ thị.

## Phạm vi lab SOC

`soc_lab_exclusions.json` liệt kê các mã được loại khỏi chỉ mục của lab theo
phạm vi người vận hành đã chọn. Danh sách không có nghĩa các kỹ thuật này không
hữu ích cho an ninh mạng nói chung; có thể cần dùng lại khi giám sát OT, an ninh
vật lý hoặc có thông tin mã nguồn ứng dụng. Các tệp ontology, bản tiếng Anh và
bản dịch gốc không bị sửa. Muốn đưa một kỹ thuật trở lại chỉ mục, bỏ mã đó khỏi
danh sách rồi chạy lại lệnh nhập D3FEND bên dưới.

## Chỉ mục tìm kiếm

Khi nhập dữ liệu, hệ thống tạo `d3fend-search-index-v2.json` trong `CHROMA_PATH`
từ các tài liệu D3FEND hiện có trong ChromaDB. Tệp này chứa chỉ mục từ khóa và
quan hệ ATT&CK–D3FEND được rút từ tài liệu đã lập chỉ mục, không gán cứng theo
loại tấn công. Các tài liệu gốc và vector vẫn nằm trong ChromaDB.

Ứng dụng kiểm tra collection và số phiên bản đoạn metadata của Chroma trước khi dùng
chỉ mục trong bộ nhớ. Khi kho thay đổi hoặc tệp chỉ mục thiếu/hỏng, chỉ mục sẽ
được dựng lại từ ChromaDB; nếu không xác định được phiên bản ổn định, hệ thống
quay về cách tìm trực tiếp. Với `RAG_PREWARM=true` (mặc định), embedding và chỉ
mục được chuẩn bị trong nền lúc ứng dụng khởi động. Có thể đặt `RAG_PREWARM=false`
trong `.env` để tắt nạp sẵn khi cần giảm tải lúc khởi động.

Giấy phép và thông báo bản quyền: xem `MITRE-D3FEND.LICENSE`.

Để bổ sung hoặc cập nhật riêng D3FEND trong collection hiện có, chạy trong môi
trường dùng cùng model embedding và đường dẫn ChromaDB của ứng dụng:

```console
python -m rag.ingest --only d3fend
```

Lệnh trên upsert theo mã D3FEND và xóa các mã thuộc danh sách loại trừ khỏi
chỉ mục, không xóa các loại tài liệu khác. Khi cần
đổi phiên bản nguồn, phải cập nhật đường dẫn/version trong `rag/ingest.py`,
kiểm tra giấy phép, rồi lập chỉ mục lại. Định dạng CSV của MITRE có thể thay
đổi; trình nhập sẽ báo lỗi nếu thiếu cột hoặc có mã trùng.
