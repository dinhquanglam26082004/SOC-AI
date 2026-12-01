# SOC-AI V2 · Phase 2

Phase 2 bổ sung `InvestigationPlanning` để chạy Triage và Planner độc lập với worker. Caller tạo `InvestigationInputs` bằng quyền backend của Phase 1 rồi gọi `InvestigationPlanning(inputs).run()`. Model và cấu hình sinh văn bản được lấy từ Ollama hiện tại.

Phase 3 bổ sung bước tiếp nhận plan và lưu task theo từng incident. [Tài liệu Phase 3](soc-ai-v2-phase-3.md)

## Luồng dữ liệu

```text
Incident Context + Data Catalog + Tool Registry
    → Triage → đọc bổ sung nếu cần → Triage cập nhật
    → giả thuyết và câu hỏi còn mở → Planner → kiểm tra cấu trúc
```

Triage trả dữ kiện, thực thể, các cách giải thích khả dĩ và câu hỏi cần kiểm chứng. Dữ kiện, thực thể và giả thuyết tham chiếu raw alert hoặc evidence nhìn thấy trong context. Hướng dẫn từ RAG được đưa vào phần guidance riêng. Triage có một vòng bổ sung tối đa hai lượt đọc. Truy vấn log dùng `LocalTools`, mặc định theo agent và cửa sổ đã được backend cấp, tối đa hai hàng kết quả mỗi lượt. Tra cứu kiến thức dùng `search_knowledge` với một kho được chọn. Phase 2 ghi audit cho các lần gọi model và công cụ.

Planner nhận giả thuyết, câu hỏi và tình trạng các nguồn có tool được cấp quyền. Mỗi nhiệm vụ có mục tiêu, câu hỏi, lý do, tham chiếu, bằng chứng cần tìm, nguồn ứng viên, ưu tiên, phụ thuộc và tiêu chí hoàn thành. Backend kiểm tra ID, liên kết với câu hỏi, nguồn được cấp và chu trình phụ thuộc. Plan có trường giới hạn quan sát, và kết quả kèm trạng thái nguồn theo nhiệm vụ. Các trạng thái này mô tả log đã lưu trong scope theo cách lấy mẫu của Phase 1.

Phase 2 sử dụng một gói context rút gọn từ Phase 1 và dành dung lượng cho prompt và dữ liệu handoff. Schema truyền cho Ollama giới hạn tham chiếu theo tập ID hoặc nguồn có trong lượt gọi. Pydantic kiểm tra lại đầu ra. Mỗi lần chạy có tối đa bốn lượt model và một lượt sửa, trong giới hạn hồ sơ. Khi model lỗi hoặc không sinh được plan hợp lệ, kết quả lưu trạng thái `failed`, lý do và số liệu lượt gọi thu được. Thời gian xử lý tính theo đồng hồ monotonic. Token lấy từ `prompt_eval_count` và `eval_count` của Ollama.

## Chạy kiểm thử độc lập

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_investigation_planning.py
.\.venv\Scripts\python.exe -m evaluation.run_planner --output data/phase2-benchmark.jsonl
```

Lệnh benchmark dùng sáu fixture telemetry độc lập trong SQLite tạm và gọi trực tiếp Ollama đã cấu hình. Kết quả JSONL gồm Triage, plan hợp lệ nếu có, trạng thái nguồn và số liệu từng lượt gọi. Có thể chọn một hoặc nhiều fixture bằng `--case`. Các fixture kiểm tra scope và chất lượng đầu ra trên tình huống kiểm soát được. Chất lượng trên sự cố thật cần được đo riêng.

| Fixture | Nội dung đánh giá |
| --- | --- |
| `same_rule_login` | Cùng Rule ID và mô tả với ca file. Log đăng nhập và xác thực lân cận cần dẫn đến câu hỏi về phiên đăng nhập. |
| `same_rule_file` | Log FIM và audit command cần dẫn đến câu hỏi về thay đổi cấu hình và tác nhân. |
| `unknown_rule` | Rule mới yêu cầu diễn giải sự kiện thay đổi thành viên nhóm từ dữ liệu hiện có. |
| `sparse_alert` | Alert thiếu chi tiết và hầu hết nguồn vắng trong mẫu. Nhiệm vụ cần làm rõ khoảng trống, với giới hạn phù hợp. |
| `competing_explanations` | Lệnh đặc quyền có thể là bảo trì hợp lệ hoặc sử dụng trái phép. Nhiệm vụ cần tìm căn cứ giúp phân biệt hai khả năng. |
| `multiple_sources` | Phiên đăng nhập dịch vụ, audit tiến trình, DNS và kết nối có thể được liên hệ qua thời gian và thực thể. |

## Kết quả kiểm thử

42 kiểm thử liên quan đạt, gồm cả ca RAG offline của Phase 1. Benchmark dùng RedSage-Qwen3-8B-DPO-GGUF Q4_K_M đang có trong Docker, Ollama 0.13.5 và context 4096. Kết quả từng lượt nằm trong `data/phase2-planner-results.jsonl`. SQLite local hiện có hai bản ghi telemetry Wazuh và chưa có alert bảo mật thích hợp. Số liệu benchmark dưới đây đến từ model thực chạy trên sáu fixture có kiểm soát.

`ok` biểu thị kế hoạch đã qua kiểm tra cấu trúc. Đánh giá nội dung đối chiếu câu hỏi, nguồn ứng viên, bằng chứng cần thiết và tiêu chí hoàn thành với telemetry của mỗi fixture. Token là tổng các lượt Ollama cho từng ca. Thời gian gồm cả đọc sơ bộ và chi phí gọi Ollama.

| Ca | Mục tiêu và khả năng kiểm chứng | Token vào / ra | Giây |
| --- | --- | ---: | ---: |
| Đăng nhập, rule 98101 | Hai nhiệm vụ xoay quanh tài khoản `deploy`, IP và nguồn Auth có dữ liệu. Một giả thuyết mô tả truy cập hợp lệ nhưng gắn nhãn `malicious`. Log xác thực không đủ để xác nhận quyền sử dụng. | 2.249 / 1.089 | 128,2 |
| Thay đổi file, rule 98101 | Hai nhiệm vụ chuyển sang FIM và Process để tìm tác nhân và tác động. Tiêu chí xác nhận quyền và tác động vượt dữ liệu trong fixture. | 1.969 / 743 | 80,6 |
| Rule 987654 | Bộ phân loại V1 trả `None`. Model tạo nhiệm vụ về thay đổi thành viên nhóm. Một lượt RAG trả trích đoạn. Catalog nhận ra nguồn Account qua metadata, còn tool Account trả rỗng với bộ lọc hiện tại. | 1.894 / 1.081 | 122,2 |
| Alert thiếu dữ liệu | Model ghi giới hạn và đưa ra hai giả thuyết. Hai nhiệm vụ vẫn đòi Auth, Account hoặc Process trong khi cả ba chưa có bản ghi trong cửa sổ. | 1.568 / 1.228 | 126,7 |
| Hai giả thuyết cạnh tranh | Model nêu được khả năng bảo trì hợp lệ và thực thi trái phép. Nó dùng nguồn Privilege nhưng mô tả nhầm rằng Process đã được quan sát. Việc xác nhận phê duyệt còn thiếu nguồn phù hợp. | 1.999 / 1.268 | 132,4 |
| Nhiều nguồn | Model nhận ra tài khoản dịch vụ và hai cách giải thích, nhưng nhiệm vụ chỉ dùng Auth. Ca này chưa chứng minh khả năng liên kết phiên đăng nhập với audit và Zeek. | 1.974 / 1.207 | 126,7 |

Hai alert có cùng Rule ID và mô tả đã dẫn tới hai nhóm nhiệm vụ khác nhau. Alert không có profile V1 vẫn lập được kế hoạch. Sáu kế hoạch đều đúng cấu trúc và mỗi ca dùng ba lượt model. Kết quả nội dung cho thấy cần kiểm tra thêm khả năng diễn đạt bằng chứng cụ thể, phân biệt hoạt động được ghi nhận với hoạt động được phê duyệt, và tận dụng đồng thời nhiều nguồn.

Trước khi chuyển kết quả vào Task Queue, cần dùng trạng thái nguồn do backend trả để nhận diện nhiệm vụ thiếu dữ liệu. Cần đánh giá lại các ca thiếu nguồn và nhiều nguồn, cùng một tập alert bảo mật đã lưu, trước khi dựa vào chất lượng plan để điều phối tự động.
