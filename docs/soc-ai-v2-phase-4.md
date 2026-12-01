# SOC-AI V2 · Phase 4

Phase 4 nối task đã nhận từ Task Queue với `AdaptiveInvestigator`. Mỗi lần chạy trả một batch truy vấn và kết quả có cấu trúc. Caller giữ checkpoint hiện tại để kiểm soát lease và quyết định bước tiếp theo.

```python
from agents.investigation_investigator import AdaptiveInvestigator

queue = inputs.task_queue()
claim = queue.claim(lease_seconds=180)
if claim:
    checkpoint = claim["checkpoint"]
    investigator = AdaptiveInvestigator(inputs)
    batch = investigator.run(checkpoint)
```

Backend có thể truyền `evidence_ids` để bổ sung bằng chứng đã chọn cho lượt kế tiếp. Context gồm mục tiêu, câu hỏi, giả thuyết, tiêu chí hoàn thành, phạm vi, trạng thái nguồn và các năng lực được cấp quyền. Bằng chứng mặc định đến từ tham chiếu của task và giả thuyết. Tool metadata được giới hạn theo kích thước context. Nguồn ứng viên của task được ưu tiên khi đóng gói. Schema tham số lấy từ Tool Registry và bộ xác thực LocalTools.

## Hành động và thực thi

Model trả tối đa ba hành động trong một lần gọi. Mỗi hành động có `id`, `task_id`, `tool`, `arguments`, `question`, `rationale`, `hypothesis_ids` và `depends_on`. Với `get_event_details`, trường tùy chọn `evidence_from` lấy event evidence đầu tiên của một hành động phụ thuộc. Backend xác thực task ID, giả thuyết, DAG, tool và các tham số đã chuẩn hóa. Tool thực thi theo grant incident và thời gian còn lại của lease, sử dụng cùng scope validation, SQLite read-only, timeout và Evidence Store.

Các hành động sẵn sàng trong một đợt được chuẩn bị trước khi thực thi. Nhóm tối đa ba truy vấn SQLite chỉ đọc độc lập dùng kết nối riêng và chạy song song khi đủ ngân sách. Truy vấn có dependency chờ đợt trước, và dependency lỗi ngăn truy vấn con chạy. Truy vấn chi tiết sự kiện, nhóm thống kê chuyên biệt và tra cứu RAG được chạy tuần tự. Khi ngân sách thiếu slot, thứ tự yêu cầu được giữ để phân bổ lượt gọi.

Fingerprint bao gồm tên tool, tham số chuẩn hóa, phạm vi và dấu vết file SQLite cùng WAL. Các yêu cầu tương đương trong cùng đợt chỉ chạy một lần. Các batch sau đọc lại kết quả `ok`, `empty` hoặc `truncated` từ audit nếu fingerprint còn khớp. Thay đổi file SQLite có thể làm mất cache ngay cả khi bản ghi mới nằm ngoài scope. RAG dùng lại kết quả tương đương trong cùng batch vì chỉ mục tri thức có vòng đời riêng. Các truy vấn Phase 4 có dấu vết phiên bản dữ liệu riêng trong Audit.

Một quyết định đã được xác thực có thể dùng lại trong cùng plan và task khi context, grant và phiên bản dữ liệu còn khớp. Backend kiểm tra lại hành động trước mỗi dispatch hoặc cache hit. Thêm evidence vào context có thể dẫn đến một lượt model mới, trong khi truy vấn tương đương vẫn có thể nhận kết quả từ Audit.

## Kết quả và số liệu

`run()` trả `actions` với trạng thái, lỗi, `task_id`, `hypothesis_ids`, evidence ID, fingerprint, call ID và thời gian truy vấn. Guidance ID được lưu riêng. Số liệu batch gồm lượt gọi model, token vào và ra khi Ollama cung cấp, thời gian model, số lượt tool đã chạy, cache hit, tổng thời gian truy vấn và thời gian thực tế của cả batch. Các hàng `model` và `tool` lưu chi tiết trong audit. Hàng `task_batch` bổ sung tóm tắt và metrics cho activity của incident.

Tóm tắt cấu trúc được tạo từ kết quả LocalTools và các hàm rút gọn aggregate hiện có. Task giữ lease để caller đánh giá tiêu chí hoàn thành bằng evidence rồi ghi outcome qua Task Queue. Một batch `ok` biểu thị các truy vấn hoàn tất, kể cả truy vấn trả rỗng.

## Kiểm thử

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_adaptive_investigator.py tests/test_investigation_tasks.py tests/test_investigation_planning.py
```

Bộ kiểm thử dùng SQLite tạm và phản hồi model cố định để kiểm tra đường nối Planner → Task Queue → Investigator, truy vấn song song thực sự, dependency, binding evidence, tool lỗi, scope, giới hạn ngân sách, cache và thay đổi dữ liệu.
