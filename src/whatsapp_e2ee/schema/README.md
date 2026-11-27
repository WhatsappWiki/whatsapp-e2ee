# 聊天消息 schema

`message.proto` 是聊天 payload 的字段定义来源，`message_pb2.py` 和 `message_pb2.pyi` 由编译器生成，运行时不再拼装描述符。`payload.Message` 继续指向生成的 `Message`，已有发送调用方式保持不变。

本次迁移收录旧动态 schema 的全部 41 种消息及 19 个枚举，包括文字、媒体、引用、设备副本、撤回、编辑、心情、投票、活动和阅后即焚控制。另收录已经离线核实并被接收路径消费的 hydrated template、URL 按钮、Native Flow、future-proof 包装、历史同步通知和群历史分享结构。未核实的字段保持未知字段，不推断类型或伪造元数据。枚举中仅有数值证据的项保留数值命名。

模板和 Native Flow 定义用于已有消息的解码及离线结构验证；不代表个人号具有对应发送权限。本次迁移不添加发送 API，不恢复按钮发送 UI，也不改变现有的发送禁用检查。

使用 proto2 保留显式默认值与字段 presence。媒体字段号、packed 选项、枚举值及现有名称保持原样。不引入新的互斥 oneof 来丢弃历史消息中并存的顶层字段或 template 的两个 hydrated 副本。认证、重试和历史存储仍使用原始字节，不把重新序列化的字节冒充原始认证输入。

`*Layout` 类型是仅供接收校验的投影：将单值字段映射成重复值以检查重复次数，避免普通 Protobuf 的合并规则掩盖歧义。业务字段值仍由标准生成类读取。它们不是发送结构。

在仓库根目录执行：

```sh
python -m pip install '.[proto]'
python tools/generate_chat_protos.py
python tools/generate_chat_protos.py --check
python -m pytest -q
```

生成器固定 `grpcio-tools==1.78.0`（libprotoc 31.1），运行环境只需要项目声明的 Protobuf runtime。生成文件随包分发，不要求线上安装 protoc。`--check` 仅比较生成文件是否过期，不设置音视频内核对齐门禁。

`tests/fixtures/pre_generated_chat_*` 在迁移前由旧动态 schema 使用合成输入生成，覆盖全部旧类型以及未知字段。无真实账号、密钥或网络消息；字段中的字节串是固定测试数据。回归直接比对这些固定字节与旧描述符，不能用新编解码器重录基准。Noise / Signal 加密、二进制节点树和媒体 RTP 不属于聊天 Protobuf schema。
