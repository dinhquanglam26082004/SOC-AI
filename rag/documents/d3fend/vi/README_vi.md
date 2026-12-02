# D3FEND Ontology — Bản tiếng Việt một phần
Kho mã nguồn chứa nội dung cần thiết để tạo bản phân phối ontology D3FEND.

## Quy trình
Chỉnh sửa `src/ontology/d3fend-protege.ttl`, lưu lại rồi chạy `make all`. Có thể chỉnh bằng trình soạn thảo văn bản hoặc Protege. Tránh thay đổi hàng loạt dòng không cần thiết để thuận tiện rà soát mã. Trước khi gửi yêu cầu hợp nhất, chạy `make pre-commit`; có thể cài tự động bằng `make pre-commit-install`.

## Phụ thuộc hệ thống
Môi trường tương thích POSIX (Red Hat Linux hoặc macOS), make, Java 21, Python 3.11 và pipenv trong PATH. Java mới hơn có thể chạy nhưng có cảnh báo phụ thuộc. Chạy `make install-deps`, sau đó `make all`. Để tạo `build/d3fend.csv` cần máy chủ d3fend-backend (README gốc ghi chưa phát hành).

## Thư mục
- dist/: bản phân phối ontology sau khi build.
- build/: tệp trung gian.
- reports/: báo cáo và kết quả kiểm thử.
- src/queries/: truy vấn và cấu hình báo cáo.
- src/ontology/: ontology cơ sở.
- src/dashboard/: mẫu dashboard tĩnh.

## Tệp chính
- d3fend-protege.ttl: ontology nguồn từ WebProtege.
- d3fend.{ttl,owl,json}: các định dạng phân phối ontology.
- d3fend-public.owl: bản hợp nhất tạm thời.
- d3fend-res-as-prop.owl: các ràng buộc dưới dạng khẳng định thuộc tính đối tượng.
- d3fend-full.owl: bản tăng cường suy luận cùng các kho tri thức, dùng tại điểm cuối SPARQL và Blazegraph.
- d3fend-architecture.owl: các thành phần kiến trúc được trích xuất.
- d3fend.csv: bảng chiến thuật và kỹ thuật phòng thủ.
- d3fend-prefixes.json: ngữ cảnh và tiền tố namespace JSON-LD.
- annotations.ttl: tệp mẫu hiện chưa sử dụng.

## Ghi chú nhà phát triển
Phiên bản được khai báo bằng D3FEND_VERSION trong Makefile. `make download-data` tải nguồn framework bên ngoài. `make dashboard` tải OCSF, NIST và CCI, kết hợp báo cáo SPARQL, tạo reports/dashboard-report.json và sao chép dashboard sang dist/dashboard/. `make update-deps` cập nhật phụ thuộc Python và Pipfile.lock.

## Docker
Chạy `docker-compose up d3fend-ontology`. Nếu cần chứng chỉ SSL riêng, đặt các tệp .pem hoặc .crt vào thư mục .local/ tại gốc dự án.

Các thông báo pháp lý và giấy phép giữ nguyên trong README.md và LICENSE.md gốc. Đây là bản dịch/tóm lược README, không phải bản dịch đầy đủ toàn kho.
