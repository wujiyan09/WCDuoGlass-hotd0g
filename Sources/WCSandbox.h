//
//  WCSandbox.h
//  沙盒扩展获取 + 微信数据容器定位。
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// 本 App 签名里带的所有 App Group。
NSArray<NSString *> *WCEntitledAppGroups(void);

/// 选出一个可用的 App Group（优先本工程自己的）。
NSString *_Nullable WCResolvedAppGroup(void);

/// 为目录 path 申请沙盒扩展。requireWrite=YES 时需验证目录写入能力；成功返回 handle（>=0），失败返回 -1。
/// method 输出本次成功/失败的原因说明，用于诊断。
/// wechatContainer 应复用本次已定位的根；为 nil 时仅在 worse_query 失败后定位一次，并附定位诊断。
int64_t WCGrantAccess(NSString *path, NSString *_Nullable wechatContainer, BOOL requireWrite, NSString *_Nullable *_Nullable method);

/// 直接尝试 Splork/hotd0g 的 PhotosFileProvider 路径；仅接受当前定位到的微信 Data UUID 根目录及其子树。
/// 成功需确认主 read-write scope 已消费、目标首次打开且 F_GETPATH 物理路径仍在该 UUID 根内。
/// requireWrite=YES 时在同一已验证目录 FD 上做临时写入/删除探测；失败释放 scope，辅助 scope 立即释放。
/// 成功主 scope 保留到进程退出，返回内部 sentinel，由 WCReleaseAccess 识别。
/// 传入调用方已确认的微信根目录；本函数校验传入路径，不再重复定位。
int64_t WCGrantHotd0gAccess(NSString *path, NSString *_Nullable wechatContainer, BOOL requireWrite, NSString *_Nullable *_Nullable method);

/// 释放 WCGrantAccess 拿到的 handle。
void WCReleaseAccess(int64_t handle);

/// 定位微信的 Data 容器根目录，例如
/// /private/var/mobile/Containers/Data/Application/<UUID>
/// 失败返回 nil，diagnostic 输出尝试过程。
NSString *_Nullable WCWeChatDataContainer(NSString *_Nullable *_Nullable diagnostic);

/// 在微信 Data 容器里递归查找所有名为 mmexpt 的目录（可能多个账号）。
/// 先直接探测已知的 mmexpt 候选路径（Library/WechatPrivate/<账号>/mmexpt 等），
/// 未命中再对容器根申请扩展后遍历整棵子树兜底。
/// diagnostic 输出容器浅层结构、遍历统计和名字带 expt 的条目，便于定位。
NSArray<NSString *> *WCExptDirectories(NSString *_Nullable *_Nullable diagnostic);

NS_ASSUME_NONNULL_END
