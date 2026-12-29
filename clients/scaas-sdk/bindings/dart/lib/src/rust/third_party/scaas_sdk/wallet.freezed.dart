// GENERATED CODE - DO NOT MODIFY BY HAND
// coverage:ignore-file
// ignore_for_file: type=lint, type=warning, deprecated_member_use, deprecated_member_use_from_same_package
// ignore_for_file: unused_element, deprecated_member_use, deprecated_member_use_from_same_package, use_function_type_syntax_for_parameters, unnecessary_const, avoid_init_to_null, invalid_override_different_default_values_named, prefer_expression_function_bodies, annotate_overrides, invalid_annotation_target, unnecessary_question_mark

part of 'wallet.dart';

// **************************************************************************
// FreezedGenerator
// **************************************************************************

// GENERATED CODE - DO NOT MODIFY BY HAND
// dart format off
T _$identity<T>(T value) => value;
/// @nodoc
mixin _$ExecuteCall {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ExecuteCall);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'ExecuteCall()';
}


}

/// @nodoc
class $ExecuteCallCopyWith<$Res>  {
$ExecuteCallCopyWith(ExecuteCall _, $Res Function(ExecuteCall) __);
}


/// Adds pattern-matching-related methods to [ExecuteCall].
extension ExecuteCallPatterns on ExecuteCall {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( ExecuteCall_Transfer value)?  transfer,TResult Function( ExecuteCall_Opaque value)?  opaque,required TResult orElse(),}){
final _that = this;
switch (_that) {
case ExecuteCall_Transfer() when transfer != null:
return transfer(_that);case ExecuteCall_Opaque() when opaque != null:
return opaque(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( ExecuteCall_Transfer value)  transfer,required TResult Function( ExecuteCall_Opaque value)  opaque,}){
final _that = this;
switch (_that) {
case ExecuteCall_Transfer():
return transfer(_that);case ExecuteCall_Opaque():
return opaque(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( ExecuteCall_Transfer value)?  transfer,TResult? Function( ExecuteCall_Opaque value)?  opaque,}){
final _that = this;
switch (_that) {
case ExecuteCall_Transfer() when transfer != null:
return transfer(_that);case ExecuteCall_Opaque() when opaque != null:
return opaque(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String token,  String to,  String amount)?  transfer,TResult Function( String target,  String value,  String data,  AllowOpaqueCall? allow)?  opaque,required TResult orElse(),}) {final _that = this;
switch (_that) {
case ExecuteCall_Transfer() when transfer != null:
return transfer(_that.token,_that.to,_that.amount);case ExecuteCall_Opaque() when opaque != null:
return opaque(_that.target,_that.value,_that.data,_that.allow);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String token,  String to,  String amount)  transfer,required TResult Function( String target,  String value,  String data,  AllowOpaqueCall? allow)  opaque,}) {final _that = this;
switch (_that) {
case ExecuteCall_Transfer():
return transfer(_that.token,_that.to,_that.amount);case ExecuteCall_Opaque():
return opaque(_that.target,_that.value,_that.data,_that.allow);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String token,  String to,  String amount)?  transfer,TResult? Function( String target,  String value,  String data,  AllowOpaqueCall? allow)?  opaque,}) {final _that = this;
switch (_that) {
case ExecuteCall_Transfer() when transfer != null:
return transfer(_that.token,_that.to,_that.amount);case ExecuteCall_Opaque() when opaque != null:
return opaque(_that.target,_that.value,_that.data,_that.allow);case _:
  return null;

}
}

}

/// @nodoc


class ExecuteCall_Transfer extends ExecuteCall {
  const ExecuteCall_Transfer({required this.token, required this.to, required this.amount}): super._();
  

 final  String token;
 final  String to;
 final  String amount;

/// Create a copy of ExecuteCall
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ExecuteCall_TransferCopyWith<ExecuteCall_Transfer> get copyWith => _$ExecuteCall_TransferCopyWithImpl<ExecuteCall_Transfer>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ExecuteCall_Transfer&&(identical(other.token, token) || other.token == token)&&(identical(other.to, to) || other.to == to)&&(identical(other.amount, amount) || other.amount == amount));
}


@override
int get hashCode {
    return Object.hash(runtimeType,token,to,amount);
}

@override
String toString() {
    return 'ExecuteCall.transfer(token: $token, to: $to, amount: $amount)';
}


}

/// @nodoc
abstract mixin class $ExecuteCall_TransferCopyWith<$Res> implements $ExecuteCallCopyWith<$Res> {
  factory $ExecuteCall_TransferCopyWith(ExecuteCall_Transfer value, $Res Function(ExecuteCall_Transfer) _then) = _$ExecuteCall_TransferCopyWithImpl;
@useResult
$Res call({
 String token, String to, String amount
});




}
/// @nodoc
class _$ExecuteCall_TransferCopyWithImpl<$Res>
    implements $ExecuteCall_TransferCopyWith<$Res> {
  _$ExecuteCall_TransferCopyWithImpl(this._self, this._then);

  final ExecuteCall_Transfer _self;
  final $Res Function(ExecuteCall_Transfer) _then;

/// Create a copy of ExecuteCall
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? token = null,Object? to = null,Object? amount = null,}) {
  return _then(ExecuteCall_Transfer(
token: null == token ? _self.token : token // ignore: cast_nullable_to_non_nullable
as String,to: null == to ? _self.to : to // ignore: cast_nullable_to_non_nullable
as String,amount: null == amount ? _self.amount : amount // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class ExecuteCall_Opaque extends ExecuteCall {
  const ExecuteCall_Opaque({required this.target, required this.value, required this.data, this.allow}): super._();
  

 final  String target;
 final  String value;
 final  String data;
 final  AllowOpaqueCall? allow;

/// Create a copy of ExecuteCall
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$ExecuteCall_OpaqueCopyWith<ExecuteCall_Opaque> get copyWith => _$ExecuteCall_OpaqueCopyWithImpl<ExecuteCall_Opaque>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is ExecuteCall_Opaque&&(identical(other.target, target) || other.target == target)&&(identical(other.value, value) || other.value == value)&&(identical(other.data, data) || other.data == data)&&(identical(other.allow, allow) || other.allow == allow));
}


@override
int get hashCode {
    return Object.hash(runtimeType,target,value,data,allow);
}

@override
String toString() {
    return 'ExecuteCall.opaque(target: $target, value: $value, data: $data, allow: $allow)';
}


}

/// @nodoc
abstract mixin class $ExecuteCall_OpaqueCopyWith<$Res> implements $ExecuteCallCopyWith<$Res> {
  factory $ExecuteCall_OpaqueCopyWith(ExecuteCall_Opaque value, $Res Function(ExecuteCall_Opaque) _then) = _$ExecuteCall_OpaqueCopyWithImpl;
@useResult
$Res call({
 String target, String value, String data, AllowOpaqueCall? allow
});




}
/// @nodoc
class _$ExecuteCall_OpaqueCopyWithImpl<$Res>
    implements $ExecuteCall_OpaqueCopyWith<$Res> {
  _$ExecuteCall_OpaqueCopyWithImpl(this._self, this._then);

  final ExecuteCall_Opaque _self;
  final $Res Function(ExecuteCall_Opaque) _then;

/// Create a copy of ExecuteCall
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? target = null,Object? value = null,Object? data = null,Object? allow = freezed,}) {
  return _then(ExecuteCall_Opaque(
target: null == target ? _self.target : target // ignore: cast_nullable_to_non_nullable
as String,value: null == value ? _self.value : value // ignore: cast_nullable_to_non_nullable
as String,data: null == data ? _self.data : data // ignore: cast_nullable_to_non_nullable
as String,allow: freezed == allow ? _self.allow : allow // ignore: cast_nullable_to_non_nullable
as AllowOpaqueCall?,
  ));
}


}

/// @nodoc
mixin _$NotNow {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotNow);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotNow()';
}


}

/// @nodoc
class $NotNowCopyWith<$Res>  {
$NotNowCopyWith(NotNow _, $Res Function(NotNow) __);
}


/// Adds pattern-matching-related methods to [NotNow].
extension NotNowPatterns on NotNow {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( NotNow_RelayLimit value)?  relayLimit,TResult Function( NotNow_NotYet value)?  notYet,TResult Function( NotNow_Deprecated value)?  deprecated,TResult Function( NotNow_KindDisabled value)?  kindDisabled,required TResult orElse(),}){
final _that = this;
switch (_that) {
case NotNow_RelayLimit() when relayLimit != null:
return relayLimit(_that);case NotNow_NotYet() when notYet != null:
return notYet(_that);case NotNow_Deprecated() when deprecated != null:
return deprecated(_that);case NotNow_KindDisabled() when kindDisabled != null:
return kindDisabled(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( NotNow_RelayLimit value)  relayLimit,required TResult Function( NotNow_NotYet value)  notYet,required TResult Function( NotNow_Deprecated value)  deprecated,required TResult Function( NotNow_KindDisabled value)  kindDisabled,}){
final _that = this;
switch (_that) {
case NotNow_RelayLimit():
return relayLimit(_that);case NotNow_NotYet():
return notYet(_that);case NotNow_Deprecated():
return deprecated(_that);case NotNow_KindDisabled():
return kindDisabled(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( NotNow_RelayLimit value)?  relayLimit,TResult? Function( NotNow_NotYet value)?  notYet,TResult? Function( NotNow_Deprecated value)?  deprecated,TResult? Function( NotNow_KindDisabled value)?  kindDisabled,}){
final _that = this;
switch (_that) {
case NotNow_RelayLimit() when relayLimit != null:
return relayLimit(_that);case NotNow_NotYet() when notYet != null:
return notYet(_that);case NotNow_Deprecated() when deprecated != null:
return deprecated(_that);case NotNow_KindDisabled() when kindDisabled != null:
return kindDisabled(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  relayLimit,TResult Function( BigInt publicFrom)?  notYet,TResult Function()?  deprecated,TResult Function()?  kindDisabled,required TResult orElse(),}) {final _that = this;
switch (_that) {
case NotNow_RelayLimit() when relayLimit != null:
return relayLimit();case NotNow_NotYet() when notYet != null:
return notYet(_that.publicFrom);case NotNow_Deprecated() when deprecated != null:
return deprecated();case NotNow_KindDisabled() when kindDisabled != null:
return kindDisabled();case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  relayLimit,required TResult Function( BigInt publicFrom)  notYet,required TResult Function()  deprecated,required TResult Function()  kindDisabled,}) {final _that = this;
switch (_that) {
case NotNow_RelayLimit():
return relayLimit();case NotNow_NotYet():
return notYet(_that.publicFrom);case NotNow_Deprecated():
return deprecated();case NotNow_KindDisabled():
return kindDisabled();}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  relayLimit,TResult? Function( BigInt publicFrom)?  notYet,TResult? Function()?  deprecated,TResult? Function()?  kindDisabled,}) {final _that = this;
switch (_that) {
case NotNow_RelayLimit() when relayLimit != null:
return relayLimit();case NotNow_NotYet() when notYet != null:
return notYet(_that.publicFrom);case NotNow_Deprecated() when deprecated != null:
return deprecated();case NotNow_KindDisabled() when kindDisabled != null:
return kindDisabled();case _:
  return null;

}
}

}

/// @nodoc


class NotNow_RelayLimit extends NotNow {
  const NotNow_RelayLimit(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotNow_RelayLimit);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotNow.relayLimit()';
}


}




/// @nodoc


class NotNow_NotYet extends NotNow {
  const NotNow_NotYet({required this.publicFrom}): super._();
  

 final  BigInt publicFrom;

/// Create a copy of NotNow
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$NotNow_NotYetCopyWith<NotNow_NotYet> get copyWith => _$NotNow_NotYetCopyWithImpl<NotNow_NotYet>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotNow_NotYet&&(identical(other.publicFrom, publicFrom) || other.publicFrom == publicFrom));
}


@override
int get hashCode {
    return Object.hash(runtimeType,publicFrom);
}

@override
String toString() {
    return 'NotNow.notYet(publicFrom: $publicFrom)';
}


}

/// @nodoc
abstract mixin class $NotNow_NotYetCopyWith<$Res> implements $NotNowCopyWith<$Res> {
  factory $NotNow_NotYetCopyWith(NotNow_NotYet value, $Res Function(NotNow_NotYet) _then) = _$NotNow_NotYetCopyWithImpl;
@useResult
$Res call({
 BigInt publicFrom
});




}
/// @nodoc
class _$NotNow_NotYetCopyWithImpl<$Res>
    implements $NotNow_NotYetCopyWith<$Res> {
  _$NotNow_NotYetCopyWithImpl(this._self, this._then);

  final NotNow_NotYet _self;
  final $Res Function(NotNow_NotYet) _then;

/// Create a copy of NotNow
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? publicFrom = null,}) {
  return _then(NotNow_NotYet(
publicFrom: null == publicFrom ? _self.publicFrom : publicFrom // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class NotNow_Deprecated extends NotNow {
  const NotNow_Deprecated(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotNow_Deprecated);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotNow.deprecated()';
}


}




/// @nodoc


class NotNow_KindDisabled extends NotNow {
  const NotNow_KindDisabled(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotNow_KindDisabled);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotNow.kindDisabled()';
}


}




/// @nodoc
mixin _$NotPossible {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible()';
}


}

/// @nodoc
class $NotPossibleCopyWith<$Res>  {
$NotPossibleCopyWith(NotPossible _, $Res Function(NotPossible) __);
}


/// Adds pattern-matching-related methods to [NotPossible].
extension NotPossiblePatterns on NotPossible {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( NotPossible_Decimals value)?  decimals,TResult Function( NotPossible_NoRelease value)?  noRelease,TResult Function( NotPossible_NoHook value)?  noHook,TResult Function( NotPossible_NoPrecompile value)?  noPrecompile,TResult Function( NotPossible_NoPool value)?  noPool,TResult Function( NotPossible_NoKeyKind value)?  noKeyKind,TResult Function( NotPossible_NotPqzl value)?  notPqzl,TResult Function( NotPossible_UnderlyingRefused value)?  underlyingRefused,required TResult orElse(),}){
final _that = this;
switch (_that) {
case NotPossible_Decimals() when decimals != null:
return decimals(_that);case NotPossible_NoRelease() when noRelease != null:
return noRelease(_that);case NotPossible_NoHook() when noHook != null:
return noHook(_that);case NotPossible_NoPrecompile() when noPrecompile != null:
return noPrecompile(_that);case NotPossible_NoPool() when noPool != null:
return noPool(_that);case NotPossible_NoKeyKind() when noKeyKind != null:
return noKeyKind(_that);case NotPossible_NotPqzl() when notPqzl != null:
return notPqzl(_that);case NotPossible_UnderlyingRefused() when underlyingRefused != null:
return underlyingRefused(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( NotPossible_Decimals value)  decimals,required TResult Function( NotPossible_NoRelease value)  noRelease,required TResult Function( NotPossible_NoHook value)  noHook,required TResult Function( NotPossible_NoPrecompile value)  noPrecompile,required TResult Function( NotPossible_NoPool value)  noPool,required TResult Function( NotPossible_NoKeyKind value)  noKeyKind,required TResult Function( NotPossible_NotPqzl value)  notPqzl,required TResult Function( NotPossible_UnderlyingRefused value)  underlyingRefused,}){
final _that = this;
switch (_that) {
case NotPossible_Decimals():
return decimals(_that);case NotPossible_NoRelease():
return noRelease(_that);case NotPossible_NoHook():
return noHook(_that);case NotPossible_NoPrecompile():
return noPrecompile(_that);case NotPossible_NoPool():
return noPool(_that);case NotPossible_NoKeyKind():
return noKeyKind(_that);case NotPossible_NotPqzl():
return notPqzl(_that);case NotPossible_UnderlyingRefused():
return underlyingRefused(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( NotPossible_Decimals value)?  decimals,TResult? Function( NotPossible_NoRelease value)?  noRelease,TResult? Function( NotPossible_NoHook value)?  noHook,TResult? Function( NotPossible_NoPrecompile value)?  noPrecompile,TResult? Function( NotPossible_NoPool value)?  noPool,TResult? Function( NotPossible_NoKeyKind value)?  noKeyKind,TResult? Function( NotPossible_NotPqzl value)?  notPqzl,TResult? Function( NotPossible_UnderlyingRefused value)?  underlyingRefused,}){
final _that = this;
switch (_that) {
case NotPossible_Decimals() when decimals != null:
return decimals(_that);case NotPossible_NoRelease() when noRelease != null:
return noRelease(_that);case NotPossible_NoHook() when noHook != null:
return noHook(_that);case NotPossible_NoPrecompile() when noPrecompile != null:
return noPrecompile(_that);case NotPossible_NoPool() when noPool != null:
return noPool(_that);case NotPossible_NoKeyKind() when noKeyKind != null:
return noKeyKind(_that);case NotPossible_NotPqzl() when notPqzl != null:
return notPqzl(_that);case NotPossible_UnderlyingRefused() when underlyingRefused != null:
return underlyingRefused(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  decimals,TResult Function()?  noRelease,TResult Function()?  noHook,TResult Function()?  noPrecompile,TResult Function()?  noPool,TResult Function()?  noKeyKind,TResult Function()?  notPqzl,TResult Function( String error)?  underlyingRefused,required TResult orElse(),}) {final _that = this;
switch (_that) {
case NotPossible_Decimals() when decimals != null:
return decimals();case NotPossible_NoRelease() when noRelease != null:
return noRelease();case NotPossible_NoHook() when noHook != null:
return noHook();case NotPossible_NoPrecompile() when noPrecompile != null:
return noPrecompile();case NotPossible_NoPool() when noPool != null:
return noPool();case NotPossible_NoKeyKind() when noKeyKind != null:
return noKeyKind();case NotPossible_NotPqzl() when notPqzl != null:
return notPqzl();case NotPossible_UnderlyingRefused() when underlyingRefused != null:
return underlyingRefused(_that.error);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  decimals,required TResult Function()  noRelease,required TResult Function()  noHook,required TResult Function()  noPrecompile,required TResult Function()  noPool,required TResult Function()  noKeyKind,required TResult Function()  notPqzl,required TResult Function( String error)  underlyingRefused,}) {final _that = this;
switch (_that) {
case NotPossible_Decimals():
return decimals();case NotPossible_NoRelease():
return noRelease();case NotPossible_NoHook():
return noHook();case NotPossible_NoPrecompile():
return noPrecompile();case NotPossible_NoPool():
return noPool();case NotPossible_NoKeyKind():
return noKeyKind();case NotPossible_NotPqzl():
return notPqzl();case NotPossible_UnderlyingRefused():
return underlyingRefused(_that.error);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  decimals,TResult? Function()?  noRelease,TResult? Function()?  noHook,TResult? Function()?  noPrecompile,TResult? Function()?  noPool,TResult? Function()?  noKeyKind,TResult? Function()?  notPqzl,TResult? Function( String error)?  underlyingRefused,}) {final _that = this;
switch (_that) {
case NotPossible_Decimals() when decimals != null:
return decimals();case NotPossible_NoRelease() when noRelease != null:
return noRelease();case NotPossible_NoHook() when noHook != null:
return noHook();case NotPossible_NoPrecompile() when noPrecompile != null:
return noPrecompile();case NotPossible_NoPool() when noPool != null:
return noPool();case NotPossible_NoKeyKind() when noKeyKind != null:
return noKeyKind();case NotPossible_NotPqzl() when notPqzl != null:
return notPqzl();case NotPossible_UnderlyingRefused() when underlyingRefused != null:
return underlyingRefused(_that.error);case _:
  return null;

}
}

}

/// @nodoc


class NotPossible_Decimals extends NotPossible {
  const NotPossible_Decimals(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_Decimals);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible.decimals()';
}


}




/// @nodoc


class NotPossible_NoRelease extends NotPossible {
  const NotPossible_NoRelease(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_NoRelease);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible.noRelease()';
}


}




/// @nodoc


class NotPossible_NoHook extends NotPossible {
  const NotPossible_NoHook(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_NoHook);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible.noHook()';
}


}




/// @nodoc


class NotPossible_NoPrecompile extends NotPossible {
  const NotPossible_NoPrecompile(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_NoPrecompile);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible.noPrecompile()';
}


}




/// @nodoc


class NotPossible_NoPool extends NotPossible {
  const NotPossible_NoPool(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_NoPool);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible.noPool()';
}


}




/// @nodoc


class NotPossible_NoKeyKind extends NotPossible {
  const NotPossible_NoKeyKind(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_NoKeyKind);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible.noKeyKind()';
}


}




/// @nodoc


class NotPossible_NotPqzl extends NotPossible {
  const NotPossible_NotPqzl(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_NotPqzl);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'NotPossible.notPqzl()';
}


}




/// @nodoc


class NotPossible_UnderlyingRefused extends NotPossible {
  const NotPossible_UnderlyingRefused({required this.error}): super._();
  

 final  String error;

/// Create a copy of NotPossible
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$NotPossible_UnderlyingRefusedCopyWith<NotPossible_UnderlyingRefused> get copyWith => _$NotPossible_UnderlyingRefusedCopyWithImpl<NotPossible_UnderlyingRefused>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is NotPossible_UnderlyingRefused&&(identical(other.error, error) || other.error == error));
}


@override
int get hashCode {
    return Object.hash(runtimeType,error);
}

@override
String toString() {
    return 'NotPossible.underlyingRefused(error: $error)';
}


}

/// @nodoc
abstract mixin class $NotPossible_UnderlyingRefusedCopyWith<$Res> implements $NotPossibleCopyWith<$Res> {
  factory $NotPossible_UnderlyingRefusedCopyWith(NotPossible_UnderlyingRefused value, $Res Function(NotPossible_UnderlyingRefused) _then) = _$NotPossible_UnderlyingRefusedCopyWithImpl;
@useResult
$Res call({
 String error
});




}
/// @nodoc
class _$NotPossible_UnderlyingRefusedCopyWithImpl<$Res>
    implements $NotPossible_UnderlyingRefusedCopyWith<$Res> {
  _$NotPossible_UnderlyingRefusedCopyWithImpl(this._self, this._then);

  final NotPossible_UnderlyingRefused _self;
  final $Res Function(NotPossible_UnderlyingRefused) _then;

/// Create a copy of NotPossible
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? error = null,}) {
  return _then(NotPossible_UnderlyingRefused(
error: null == error ? _self.error : error // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PayBody {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PayBody);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PayBody()';
}


}

/// @nodoc
class $PayBodyCopyWith<$Res>  {
$PayBodyCopyWith(PayBody _, $Res Function(PayBody) __);
}


/// Adds pattern-matching-related methods to [PayBody].
extension PayBodyPatterns on PayBody {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PayBody_None value)?  none,TResult Function( PayBody_Note value)?  note,TResult Function( PayBody_CreditorRef value)?  creditorRef,TResult Function( PayBody_BoundCall value)?  boundCall,TResult Function( PayBody_Ciphertext value)?  ciphertext,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PayBody_None() when none != null:
return none(_that);case PayBody_Note() when note != null:
return note(_that);case PayBody_CreditorRef() when creditorRef != null:
return creditorRef(_that);case PayBody_BoundCall() when boundCall != null:
return boundCall(_that);case PayBody_Ciphertext() when ciphertext != null:
return ciphertext(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PayBody_None value)  none,required TResult Function( PayBody_Note value)  note,required TResult Function( PayBody_CreditorRef value)  creditorRef,required TResult Function( PayBody_BoundCall value)  boundCall,required TResult Function( PayBody_Ciphertext value)  ciphertext,}){
final _that = this;
switch (_that) {
case PayBody_None():
return none(_that);case PayBody_Note():
return note(_that);case PayBody_CreditorRef():
return creditorRef(_that);case PayBody_BoundCall():
return boundCall(_that);case PayBody_Ciphertext():
return ciphertext(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PayBody_None value)?  none,TResult? Function( PayBody_Note value)?  note,TResult? Function( PayBody_CreditorRef value)?  creditorRef,TResult? Function( PayBody_BoundCall value)?  boundCall,TResult? Function( PayBody_Ciphertext value)?  ciphertext,}){
final _that = this;
switch (_that) {
case PayBody_None() when none != null:
return none(_that);case PayBody_Note() when note != null:
return note(_that);case PayBody_CreditorRef() when creditorRef != null:
return creditorRef(_that);case PayBody_BoundCall() when boundCall != null:
return boundCall(_that);case PayBody_Ciphertext() when ciphertext != null:
return ciphertext(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function()?  none,TResult Function( String note)?  note,TResult Function( String creditorRef,  BigInt dueDate)?  creditorRef,TResult Function( String chainId,  String target,  String callHash)?  boundCall,TResult Function( String ciphertext)?  ciphertext,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PayBody_None() when none != null:
return none();case PayBody_Note() when note != null:
return note(_that.note);case PayBody_CreditorRef() when creditorRef != null:
return creditorRef(_that.creditorRef,_that.dueDate);case PayBody_BoundCall() when boundCall != null:
return boundCall(_that.chainId,_that.target,_that.callHash);case PayBody_Ciphertext() when ciphertext != null:
return ciphertext(_that.ciphertext);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function()  none,required TResult Function( String note)  note,required TResult Function( String creditorRef,  BigInt dueDate)  creditorRef,required TResult Function( String chainId,  String target,  String callHash)  boundCall,required TResult Function( String ciphertext)  ciphertext,}) {final _that = this;
switch (_that) {
case PayBody_None():
return none();case PayBody_Note():
return note(_that.note);case PayBody_CreditorRef():
return creditorRef(_that.creditorRef,_that.dueDate);case PayBody_BoundCall():
return boundCall(_that.chainId,_that.target,_that.callHash);case PayBody_Ciphertext():
return ciphertext(_that.ciphertext);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function()?  none,TResult? Function( String note)?  note,TResult? Function( String creditorRef,  BigInt dueDate)?  creditorRef,TResult? Function( String chainId,  String target,  String callHash)?  boundCall,TResult? Function( String ciphertext)?  ciphertext,}) {final _that = this;
switch (_that) {
case PayBody_None() when none != null:
return none();case PayBody_Note() when note != null:
return note(_that.note);case PayBody_CreditorRef() when creditorRef != null:
return creditorRef(_that.creditorRef,_that.dueDate);case PayBody_BoundCall() when boundCall != null:
return boundCall(_that.chainId,_that.target,_that.callHash);case PayBody_Ciphertext() when ciphertext != null:
return ciphertext(_that.ciphertext);case _:
  return null;

}
}

}

/// @nodoc


class PayBody_None extends PayBody {
  const PayBody_None(): super._();
  






@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PayBody_None);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PayBody.none()';
}


}




/// @nodoc


class PayBody_Note extends PayBody {
  const PayBody_Note({required this.note}): super._();
  

 final  String note;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PayBody_NoteCopyWith<PayBody_Note> get copyWith => _$PayBody_NoteCopyWithImpl<PayBody_Note>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PayBody_Note&&(identical(other.note, note) || other.note == note));
}


@override
int get hashCode {
    return Object.hash(runtimeType,note);
}

@override
String toString() {
    return 'PayBody.note(note: $note)';
}


}

/// @nodoc
abstract mixin class $PayBody_NoteCopyWith<$Res> implements $PayBodyCopyWith<$Res> {
  factory $PayBody_NoteCopyWith(PayBody_Note value, $Res Function(PayBody_Note) _then) = _$PayBody_NoteCopyWithImpl;
@useResult
$Res call({
 String note
});




}
/// @nodoc
class _$PayBody_NoteCopyWithImpl<$Res>
    implements $PayBody_NoteCopyWith<$Res> {
  _$PayBody_NoteCopyWithImpl(this._self, this._then);

  final PayBody_Note _self;
  final $Res Function(PayBody_Note) _then;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? note = null,}) {
  return _then(PayBody_Note(
note: null == note ? _self.note : note // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PayBody_CreditorRef extends PayBody {
  const PayBody_CreditorRef({required this.creditorRef, required this.dueDate}): super._();
  

 final  String creditorRef;
 final  BigInt dueDate;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PayBody_CreditorRefCopyWith<PayBody_CreditorRef> get copyWith => _$PayBody_CreditorRefCopyWithImpl<PayBody_CreditorRef>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PayBody_CreditorRef&&(identical(other.creditorRef, creditorRef) || other.creditorRef == creditorRef)&&(identical(other.dueDate, dueDate) || other.dueDate == dueDate));
}


@override
int get hashCode {
    return Object.hash(runtimeType,creditorRef,dueDate);
}

@override
String toString() {
    return 'PayBody.creditorRef(creditorRef: $creditorRef, dueDate: $dueDate)';
}


}

/// @nodoc
abstract mixin class $PayBody_CreditorRefCopyWith<$Res> implements $PayBodyCopyWith<$Res> {
  factory $PayBody_CreditorRefCopyWith(PayBody_CreditorRef value, $Res Function(PayBody_CreditorRef) _then) = _$PayBody_CreditorRefCopyWithImpl;
@useResult
$Res call({
 String creditorRef, BigInt dueDate
});




}
/// @nodoc
class _$PayBody_CreditorRefCopyWithImpl<$Res>
    implements $PayBody_CreditorRefCopyWith<$Res> {
  _$PayBody_CreditorRefCopyWithImpl(this._self, this._then);

  final PayBody_CreditorRef _self;
  final $Res Function(PayBody_CreditorRef) _then;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? creditorRef = null,Object? dueDate = null,}) {
  return _then(PayBody_CreditorRef(
creditorRef: null == creditorRef ? _self.creditorRef : creditorRef // ignore: cast_nullable_to_non_nullable
as String,dueDate: null == dueDate ? _self.dueDate : dueDate // ignore: cast_nullable_to_non_nullable
as BigInt,
  ));
}


}

/// @nodoc


class PayBody_BoundCall extends PayBody {
  const PayBody_BoundCall({required this.chainId, required this.target, required this.callHash}): super._();
  

 final  String chainId;
 final  String target;
 final  String callHash;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PayBody_BoundCallCopyWith<PayBody_BoundCall> get copyWith => _$PayBody_BoundCallCopyWithImpl<PayBody_BoundCall>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PayBody_BoundCall&&(identical(other.chainId, chainId) || other.chainId == chainId)&&(identical(other.target, target) || other.target == target)&&(identical(other.callHash, callHash) || other.callHash == callHash));
}


@override
int get hashCode {
    return Object.hash(runtimeType,chainId,target,callHash);
}

@override
String toString() {
    return 'PayBody.boundCall(chainId: $chainId, target: $target, callHash: $callHash)';
}


}

/// @nodoc
abstract mixin class $PayBody_BoundCallCopyWith<$Res> implements $PayBodyCopyWith<$Res> {
  factory $PayBody_BoundCallCopyWith(PayBody_BoundCall value, $Res Function(PayBody_BoundCall) _then) = _$PayBody_BoundCallCopyWithImpl;
@useResult
$Res call({
 String chainId, String target, String callHash
});




}
/// @nodoc
class _$PayBody_BoundCallCopyWithImpl<$Res>
    implements $PayBody_BoundCallCopyWith<$Res> {
  _$PayBody_BoundCallCopyWithImpl(this._self, this._then);

  final PayBody_BoundCall _self;
  final $Res Function(PayBody_BoundCall) _then;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? chainId = null,Object? target = null,Object? callHash = null,}) {
  return _then(PayBody_BoundCall(
chainId: null == chainId ? _self.chainId : chainId // ignore: cast_nullable_to_non_nullable
as String,target: null == target ? _self.target : target // ignore: cast_nullable_to_non_nullable
as String,callHash: null == callHash ? _self.callHash : callHash // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PayBody_Ciphertext extends PayBody {
  const PayBody_Ciphertext({required this.ciphertext}): super._();
  

 final  String ciphertext;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PayBody_CiphertextCopyWith<PayBody_Ciphertext> get copyWith => _$PayBody_CiphertextCopyWithImpl<PayBody_Ciphertext>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PayBody_Ciphertext&&(identical(other.ciphertext, ciphertext) || other.ciphertext == ciphertext));
}


@override
int get hashCode {
    return Object.hash(runtimeType,ciphertext);
}

@override
String toString() {
    return 'PayBody.ciphertext(ciphertext: $ciphertext)';
}


}

/// @nodoc
abstract mixin class $PayBody_CiphertextCopyWith<$Res> implements $PayBodyCopyWith<$Res> {
  factory $PayBody_CiphertextCopyWith(PayBody_Ciphertext value, $Res Function(PayBody_Ciphertext) _then) = _$PayBody_CiphertextCopyWithImpl;
@useResult
$Res call({
 String ciphertext
});




}
/// @nodoc
class _$PayBody_CiphertextCopyWithImpl<$Res>
    implements $PayBody_CiphertextCopyWith<$Res> {
  _$PayBody_CiphertextCopyWithImpl(this._self, this._then);

  final PayBody_Ciphertext _self;
  final $Res Function(PayBody_Ciphertext) _then;

/// Create a copy of PayBody
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? ciphertext = null,}) {
  return _then(PayBody_Ciphertext(
ciphertext: null == ciphertext ? _self.ciphertext : ciphertext // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc
mixin _$PublicWrapResult {





@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PublicWrapResult);
}


@override
int get hashCode => runtimeType.hashCode;

@override
String toString() {
    return 'PublicWrapResult()';
}


}

/// @nodoc
class $PublicWrapResultCopyWith<$Res>  {
$PublicWrapResultCopyWith(PublicWrapResult _, $Res Function(PublicWrapResult) __);
}


/// Adds pattern-matching-related methods to [PublicWrapResult].
extension PublicWrapResultPatterns on PublicWrapResult {
/// A variant of `map` that fallback to returning `orElse`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeMap<TResult extends Object?>({TResult Function( PublicWrapResult_Exists value)?  exists,TResult Function( PublicWrapResult_Created value)?  created,TResult Function( PublicWrapResult_NotPossible value)?  notPossible,TResult Function( PublicWrapResult_NotNow value)?  notNow,required TResult orElse(),}){
final _that = this;
switch (_that) {
case PublicWrapResult_Exists() when exists != null:
return exists(_that);case PublicWrapResult_Created() when created != null:
return created(_that);case PublicWrapResult_NotPossible() when notPossible != null:
return notPossible(_that);case PublicWrapResult_NotNow() when notNow != null:
return notNow(_that);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// Callbacks receives the raw object, upcasted.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case final Subclass2 value:
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult map<TResult extends Object?>({required TResult Function( PublicWrapResult_Exists value)  exists,required TResult Function( PublicWrapResult_Created value)  created,required TResult Function( PublicWrapResult_NotPossible value)  notPossible,required TResult Function( PublicWrapResult_NotNow value)  notNow,}){
final _that = this;
switch (_that) {
case PublicWrapResult_Exists():
return exists(_that);case PublicWrapResult_Created():
return created(_that);case PublicWrapResult_NotPossible():
return notPossible(_that);case PublicWrapResult_NotNow():
return notNow(_that);}
}
/// A variant of `map` that fallback to returning `null`.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case final Subclass value:
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? mapOrNull<TResult extends Object?>({TResult? Function( PublicWrapResult_Exists value)?  exists,TResult? Function( PublicWrapResult_Created value)?  created,TResult? Function( PublicWrapResult_NotPossible value)?  notPossible,TResult? Function( PublicWrapResult_NotNow value)?  notNow,}){
final _that = this;
switch (_that) {
case PublicWrapResult_Exists() when exists != null:
return exists(_that);case PublicWrapResult_Created() when created != null:
return created(_that);case PublicWrapResult_NotPossible() when notPossible != null:
return notPossible(_that);case PublicWrapResult_NotNow() when notNow != null:
return notNow(_that);case _:
  return null;

}
}
/// A variant of `when` that fallback to an `orElse` callback.
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return orElse();
/// }
/// ```

@optionalTypeArgs TResult maybeWhen<TResult extends Object?>({TResult Function( String address)?  exists,TResult Function( String address)?  created,TResult Function( NotPossible reason)?  notPossible,TResult Function( NotNow reason)?  notNow,required TResult orElse(),}) {final _that = this;
switch (_that) {
case PublicWrapResult_Exists() when exists != null:
return exists(_that.address);case PublicWrapResult_Created() when created != null:
return created(_that.address);case PublicWrapResult_NotPossible() when notPossible != null:
return notPossible(_that.reason);case PublicWrapResult_NotNow() when notNow != null:
return notNow(_that.reason);case _:
  return orElse();

}
}
/// A `switch`-like method, using callbacks.
///
/// As opposed to `map`, this offers destructuring.
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case Subclass2(:final field2):
///     return ...;
/// }
/// ```

@optionalTypeArgs TResult when<TResult extends Object?>({required TResult Function( String address)  exists,required TResult Function( String address)  created,required TResult Function( NotPossible reason)  notPossible,required TResult Function( NotNow reason)  notNow,}) {final _that = this;
switch (_that) {
case PublicWrapResult_Exists():
return exists(_that.address);case PublicWrapResult_Created():
return created(_that.address);case PublicWrapResult_NotPossible():
return notPossible(_that.reason);case PublicWrapResult_NotNow():
return notNow(_that.reason);}
}
/// A variant of `when` that fallback to returning `null`
///
/// It is equivalent to doing:
/// ```dart
/// switch (sealedClass) {
///   case Subclass(:final field):
///     return ...;
///   case _:
///     return null;
/// }
/// ```

@optionalTypeArgs TResult? whenOrNull<TResult extends Object?>({TResult? Function( String address)?  exists,TResult? Function( String address)?  created,TResult? Function( NotPossible reason)?  notPossible,TResult? Function( NotNow reason)?  notNow,}) {final _that = this;
switch (_that) {
case PublicWrapResult_Exists() when exists != null:
return exists(_that.address);case PublicWrapResult_Created() when created != null:
return created(_that.address);case PublicWrapResult_NotPossible() when notPossible != null:
return notPossible(_that.reason);case PublicWrapResult_NotNow() when notNow != null:
return notNow(_that.reason);case _:
  return null;

}
}

}

/// @nodoc


class PublicWrapResult_Exists extends PublicWrapResult {
  const PublicWrapResult_Exists({required this.address}): super._();
  

 final  String address;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PublicWrapResult_ExistsCopyWith<PublicWrapResult_Exists> get copyWith => _$PublicWrapResult_ExistsCopyWithImpl<PublicWrapResult_Exists>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PublicWrapResult_Exists&&(identical(other.address, address) || other.address == address));
}


@override
int get hashCode {
    return Object.hash(runtimeType,address);
}

@override
String toString() {
    return 'PublicWrapResult.exists(address: $address)';
}


}

/// @nodoc
abstract mixin class $PublicWrapResult_ExistsCopyWith<$Res> implements $PublicWrapResultCopyWith<$Res> {
  factory $PublicWrapResult_ExistsCopyWith(PublicWrapResult_Exists value, $Res Function(PublicWrapResult_Exists) _then) = _$PublicWrapResult_ExistsCopyWithImpl;
@useResult
$Res call({
 String address
});




}
/// @nodoc
class _$PublicWrapResult_ExistsCopyWithImpl<$Res>
    implements $PublicWrapResult_ExistsCopyWith<$Res> {
  _$PublicWrapResult_ExistsCopyWithImpl(this._self, this._then);

  final PublicWrapResult_Exists _self;
  final $Res Function(PublicWrapResult_Exists) _then;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? address = null,}) {
  return _then(PublicWrapResult_Exists(
address: null == address ? _self.address : address // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PublicWrapResult_Created extends PublicWrapResult {
  const PublicWrapResult_Created({required this.address}): super._();
  

 final  String address;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PublicWrapResult_CreatedCopyWith<PublicWrapResult_Created> get copyWith => _$PublicWrapResult_CreatedCopyWithImpl<PublicWrapResult_Created>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PublicWrapResult_Created&&(identical(other.address, address) || other.address == address));
}


@override
int get hashCode {
    return Object.hash(runtimeType,address);
}

@override
String toString() {
    return 'PublicWrapResult.created(address: $address)';
}


}

/// @nodoc
abstract mixin class $PublicWrapResult_CreatedCopyWith<$Res> implements $PublicWrapResultCopyWith<$Res> {
  factory $PublicWrapResult_CreatedCopyWith(PublicWrapResult_Created value, $Res Function(PublicWrapResult_Created) _then) = _$PublicWrapResult_CreatedCopyWithImpl;
@useResult
$Res call({
 String address
});




}
/// @nodoc
class _$PublicWrapResult_CreatedCopyWithImpl<$Res>
    implements $PublicWrapResult_CreatedCopyWith<$Res> {
  _$PublicWrapResult_CreatedCopyWithImpl(this._self, this._then);

  final PublicWrapResult_Created _self;
  final $Res Function(PublicWrapResult_Created) _then;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? address = null,}) {
  return _then(PublicWrapResult_Created(
address: null == address ? _self.address : address // ignore: cast_nullable_to_non_nullable
as String,
  ));
}


}

/// @nodoc


class PublicWrapResult_NotPossible extends PublicWrapResult {
  const PublicWrapResult_NotPossible({required this.reason}): super._();
  

 final  NotPossible reason;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PublicWrapResult_NotPossibleCopyWith<PublicWrapResult_NotPossible> get copyWith => _$PublicWrapResult_NotPossibleCopyWithImpl<PublicWrapResult_NotPossible>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PublicWrapResult_NotPossible&&(identical(other.reason, reason) || other.reason == reason));
}


@override
int get hashCode {
    return Object.hash(runtimeType,reason);
}

@override
String toString() {
    return 'PublicWrapResult.notPossible(reason: $reason)';
}


}

/// @nodoc
abstract mixin class $PublicWrapResult_NotPossibleCopyWith<$Res> implements $PublicWrapResultCopyWith<$Res> {
  factory $PublicWrapResult_NotPossibleCopyWith(PublicWrapResult_NotPossible value, $Res Function(PublicWrapResult_NotPossible) _then) = _$PublicWrapResult_NotPossibleCopyWithImpl;
@useResult
$Res call({
 NotPossible reason
});


$NotPossibleCopyWith<$Res> get reason;

}
/// @nodoc
class _$PublicWrapResult_NotPossibleCopyWithImpl<$Res>
    implements $PublicWrapResult_NotPossibleCopyWith<$Res> {
  _$PublicWrapResult_NotPossibleCopyWithImpl(this._self, this._then);

  final PublicWrapResult_NotPossible _self;
  final $Res Function(PublicWrapResult_NotPossible) _then;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? reason = null,}) {
  return _then(PublicWrapResult_NotPossible(
reason: null == reason ? _self.reason : reason // ignore: cast_nullable_to_non_nullable
as NotPossible,
  ));
}

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@override
@pragma('vm:prefer-inline')
$NotPossibleCopyWith<$Res> get reason {
  
  return $NotPossibleCopyWith<$Res>(_self.reason, (value) {
    return _then(_self.copyWith(reason: value));
  });
}
}

/// @nodoc


class PublicWrapResult_NotNow extends PublicWrapResult {
  const PublicWrapResult_NotNow({required this.reason}): super._();
  

 final  NotNow reason;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@JsonKey(includeFromJson: false, includeToJson: false)
@pragma('vm:prefer-inline')
$PublicWrapResult_NotNowCopyWith<PublicWrapResult_NotNow> get copyWith => _$PublicWrapResult_NotNowCopyWithImpl<PublicWrapResult_NotNow>(this, _$identity);



@override
bool operator ==(Object other) {
    return identical(this, other) || (other.runtimeType == runtimeType&&other is PublicWrapResult_NotNow&&(identical(other.reason, reason) || other.reason == reason));
}


@override
int get hashCode {
    return Object.hash(runtimeType,reason);
}

@override
String toString() {
    return 'PublicWrapResult.notNow(reason: $reason)';
}


}

/// @nodoc
abstract mixin class $PublicWrapResult_NotNowCopyWith<$Res> implements $PublicWrapResultCopyWith<$Res> {
  factory $PublicWrapResult_NotNowCopyWith(PublicWrapResult_NotNow value, $Res Function(PublicWrapResult_NotNow) _then) = _$PublicWrapResult_NotNowCopyWithImpl;
@useResult
$Res call({
 NotNow reason
});


$NotNowCopyWith<$Res> get reason;

}
/// @nodoc
class _$PublicWrapResult_NotNowCopyWithImpl<$Res>
    implements $PublicWrapResult_NotNowCopyWith<$Res> {
  _$PublicWrapResult_NotNowCopyWithImpl(this._self, this._then);

  final PublicWrapResult_NotNow _self;
  final $Res Function(PublicWrapResult_NotNow) _then;

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@pragma('vm:prefer-inline') $Res call({Object? reason = null,}) {
  return _then(PublicWrapResult_NotNow(
reason: null == reason ? _self.reason : reason // ignore: cast_nullable_to_non_nullable
as NotNow,
  ));
}

/// Create a copy of PublicWrapResult
/// with the given fields replaced by the non-null parameter values.
@override
@pragma('vm:prefer-inline')
$NotNowCopyWith<$Res> get reason {
  
  return $NotNowCopyWith<$Res>(_self.reason, (value) {
    return _then(_self.copyWith(reason: value));
  });
}
}

// dart format on
